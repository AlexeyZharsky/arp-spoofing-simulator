"""Логика безопасной ARP-спуфинг-симуляции внутри модели сети."""

from core.arp_table import ArpEntry, ArpTable
from core.defender import Defender
from core.events import AttackResult, AttackStatus, SimulationEvent, SimulationEventType
from core.network import NetworkSimulator


class Attacker:
    """Имитирует отравление двух ARP-записей без сетевого взаимодействия."""

    CLIENT_IP = "192.168.1.10"
    GATEWAY_IP = "192.168.1.1"

    def __init__(self, node_name: str = "Атакующий") -> None:
        """Создать контроллер атаки, связанный с именем виртуального узла."""
        self.node_name = node_name

    def start(self, network: NetworkSimulator) -> AttackResult:
        """Попытаться подменить динамические записи клиента и шлюза."""
        attacker_node = next(
            (node for node in network.get_nodes() if node.name == self.node_name),
            None,
        )
        if attacker_node is None:
            raise ValueError(f"В сети нет узла атакующего «{self.node_name}»")

        state = network.state
        if self.is_active(network):
            result = AttackResult(
                AttackStatus.ALREADY_ACTIVE,
                True,
                "Атака уже активна; повторная подмена не выполнялась.",
            )
            state.last_attack_result = result
            return result

        client_table = state.get_arp_table(self.CLIENT_IP)
        gateway_table = state.get_arp_table(self.GATEWAY_IP)
        defender = Defender(network)
        targets = (
            (self.CLIENT_IP, client_table, self.GATEWAY_IP, "клиент"),
            (self.GATEWAY_IP, gateway_table, self.CLIENT_IP, "шлюз"),
        )
        state.events.append(
            SimulationEvent.create(
                SimulationEventType.ATTACK_STARTED,
                f"Начата попытка ARP-спуфинга узлом «{self.node_name}».",
            )
        )
        state.attack_started_at = state.virtual_time_seconds
        state.attack_detected = False
        state.detection_time_seconds = None

        changed: list[tuple[str, ArpTable, str, ArpEntry]] = []
        blocked = False
        for table_ip, table, target_ip, target_name in targets:
            previous_entry = table.get_entry(target_ip)
            state.events.append(
                SimulationEvent.create(
                    SimulationEventType.SPOOF_ATTEMPT,
                    f"Попытка подмены записи {target_name}: {target_ip} → "
                    f"{attacker_node.mac_address}.",
                )
            )

            state.advance_time(state.spoof_attempt_interval_seconds)
            defender.inspect_spoof_attempt(
                table_owner_ip=table_ip,
                target_ip=target_ip,
                proposed_mac=attacker_node.mac_address,
            )
            if previous_entry is None:
                self._record_block(
                    network,
                    f"Запись {target_ip} отсутствует; подмена не выполнена.",
                )
                continue
            if previous_entry.is_static:
                blocked = True
                self._record_block(
                    network,
                    f"Статическая ARP-запись {target_ip} защищена от изменения.",
                )
                continue
            if not table.update_dynamic(target_ip, attacker_node.mac_address):
                blocked = True
                self._record_block(
                    network,
                    f"Обновление ARP-записи {target_ip} заблокировано: запись "
                    "статическая или защищена.",
                )
                continue

            changed.append((table_ip, table, target_ip, previous_entry))
            state.events.append(
                SimulationEvent.create(
                    SimulationEventType.SPOOF_SUCCEEDED,
                    f"Запись {target_ip} изменена на MAC {attacker_node.mac_address}.",
                )
            )

        if len(changed) == len(targets):
            state.attack_original_entries = {
                (table_ip, target_ip): previous_entry
                for table_ip, _, target_ip, previous_entry in changed
            }
            state.attacker_active = True
            result = AttackResult(
                AttackStatus.SUCCESS,
                True,
                (
                    "Атака успешна и обнаружена мониторингом: атакующий находится "
                    "между клиентом и шлюзом."
                    if state.attack_detected
                    else "Атака успешна: атакующий находится между клиентом и шлюзом."
                ),
                (self.CLIENT_IP, self.GATEWAY_IP),
                detected=state.attack_detected,
                detection_time_seconds=state.detection_time_seconds,
            )
            state.last_attack_result = result
            return result

        self._restore_changed_entries(changed)
        state.attacker_active = False
        state.attack_original_entries.clear()
        status = AttackStatus.BLOCKED if blocked else AttackStatus.FAILED
        message = (
            (
                "Подмена заблокирована, попытка обнаружена мониторингом."
                if state.attack_detected
                else "Защита или статическая запись не позволила завершить подмену."
            )
            if blocked
            else (
                "Попытка подмены обнаружена мониторингом, но не удалось изменить "
                "обе необходимые ARP-записи."
                if state.attack_detected
                else "Не удалось изменить обе необходимые ARP-записи."
            )
        )
        result = AttackResult(
            status,
            False,
            message,
            detected=state.attack_detected,
            detection_time_seconds=state.detection_time_seconds,
        )
        state.last_attack_result = result
        state.events.append(
            SimulationEvent.create(SimulationEventType.ATTACK_FINISHED, message)
        )
        return result

    def stop(self, network: NetworkSimulator) -> AttackResult:
        """Остановить атаку и вернуть изменённые записи к прежним значениям."""
        state = network.state
        if not state.attacker_active:
            result = AttackResult(
                AttackStatus.INACTIVE,
                False,
                "Атака не была активна.",
            )
            state.last_attack_result = result
            return result

        restored_ips: list[str] = []
        for (table_ip, target_ip), original_entry in state.attack_original_entries.items():
            state.get_arp_table(table_ip).restore_entry(original_entry)
            restored_ips.append(target_ip)

        state.attacker_active = False
        state.attack_original_entries.clear()
        message = "Атака остановлена; исходные ARP-записи восстановлены."
        result = AttackResult(
            AttackStatus.STOPPED,
            True,
            message,
            tuple(restored_ips),
        )
        state.last_attack_result = result
        state.events.append(
            SimulationEvent.create(SimulationEventType.ATTACK_FINISHED, message)
        )
        return result

    def is_active(self, network: NetworkSimulator) -> bool:
        """Определить активность по флагу модели и обеим подменённым записям."""
        if not network.state.attacker_active:
            return False
        attacker_node = next(
            (node for node in network.get_nodes() if node.name == self.node_name),
            None,
        )
        if attacker_node is None:
            return False
        client_entry = network.state.get_arp_table(self.CLIENT_IP).get_entry(
            self.GATEWAY_IP
        )
        gateway_entry = network.state.get_arp_table(self.GATEWAY_IP).get_entry(
            self.CLIENT_IP
        )
        return (
            client_entry is not None
            and not client_entry.is_static
            and client_entry.mac_address == attacker_node.mac_address
            and gateway_entry is not None
            and not gateway_entry.is_static
            and gateway_entry.mac_address == attacker_node.mac_address
        )

    def get_state(self, network: NetworkSimulator) -> AttackStatus:
        """Вернуть активное состояние или последний итог атаки."""
        if self.is_active(network):
            return AttackStatus.ACTIVE
        result = self.get_result(network)
        return result.status if result is not None else AttackStatus.INACTIVE

    def get_result(self, network: NetworkSimulator) -> AttackResult | None:
        """Получить последний результат из единого состояния симуляции."""
        return network.state.last_attack_result

    @staticmethod
    def _record_block(network: NetworkSimulator, message: str) -> None:
        """Добавить событие о блокировке или невозможности подмены."""
        network.state.events.append(
            SimulationEvent.create(SimulationEventType.ATTACK_BLOCKED, message)
        )

    @staticmethod
    def _restore_changed_entries(
        changed: list[tuple[str, ArpTable, str, ArpEntry]],
    ) -> None:
        """Откатить частичные изменения, чтобы не оставить неполную атаку."""
        for _, table, _, original_entry in changed:
            table.restore_entry(original_entry)

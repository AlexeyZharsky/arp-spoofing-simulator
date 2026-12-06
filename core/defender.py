"""Внутрипроцессные режимы защиты от ARP-спуфинга."""

from enum import Enum

from core.arp_table import ArpEntry
from core.events import SimulationEvent, SimulationEventType
from core.network import NetworkSimulator


class DefenderMode(str, Enum):
    """Доступные режимы модели защиты."""

    OFF = "off"
    STATIC = "static"
    MONITORING = "monitoring"
    COMBINED = "combined"


class Defender:
    """Управляет статическими ARP-записями и виртуальным мониторингом."""

    CLIENT_IP = "192.168.1.10"
    GATEWAY_IP = "192.168.1.1"

    def __init__(self, network: NetworkSimulator | None = None) -> None:
        """Создать контроллер защиты, при необходимости связанный с сетью."""
        self.network = network

    @property
    def is_enabled(self) -> bool:
        """Вернуть состояние защиты из связанной модели сети."""
        return self.network is not None and self.network.state.defender_enabled

    @property
    def mode(self) -> DefenderMode:
        """Вернуть установленный режим защиты."""
        if self.network is None:
            return DefenderMode.OFF
        return DefenderMode(self.network.state.defender_mode)

    def enable(
        self,
        network: NetworkSimulator | None = None,
        mode: DefenderMode = DefenderMode.COMBINED,
    ) -> None:
        """Включить выбранный режим и при необходимости зафиксировать ARP-записи."""
        target = self._resolve_network(network)
        mode = DefenderMode(mode)
        if mode is DefenderMode.OFF:
            self.disable(target)
            return

        state = target.state
        known_mappings = self._get_critical_mappings(target)
        if mode in (DefenderMode.STATIC, DefenderMode.COMBINED):
            for table_ip, target_ip in known_mappings:
                if state.get_arp_table(table_ip).get_entry(target_ip) is None:
                    raise ValueError(
                        f"Нельзя включить статическую защиту: нет записи {target_ip} "
                        f"в таблице {table_ip}"
                    )
        if state.defender_enabled:
            self._release_static_entries(target)

        state.known_arp_mappings = known_mappings
        state.protected_original_entries.clear()
        state.defender_mode = mode.value
        state.defender_enabled = True

        if mode in (DefenderMode.STATIC, DefenderMode.COMBINED):
            for (table_ip, target_ip), mac_address in known_mappings.items():
                table = state.get_arp_table(table_ip)
                correct_entry = ArpEntry(target_ip, mac_address)
                state.protected_original_entries[(table_ip, target_ip)] = correct_entry
                table.restore_entry(ArpEntry(target_ip, mac_address, is_static=True))

    def disable(self, network: NetworkSimulator | None = None) -> None:
        """Выключить защиту и вернуть фиксированные записи к корректным динамическим."""
        target = self._resolve_network(network)
        self._release_static_entries(target)
        target.state.defender_enabled = False
        target.state.defender_mode = DefenderMode.OFF.value
        target.state.known_arp_mappings.clear()

    def inspect_spoof_attempt(
        self,
        table_owner_ip: str,
        target_ip: str,
        proposed_mac: str,
        network: NetworkSimulator | None = None,
    ) -> bool:
        """Обнаружить несоответствие известной паре IP→MAC и зарегистрировать событие."""
        target = self._resolve_network(network)
        state = target.state
        if not state.defender_enabled or state.defender_mode not in (
            DefenderMode.MONITORING.value,
            DefenderMode.COMBINED.value,
        ):
            return False

        expected_mac = state.known_arp_mappings.get((table_owner_ip, target_ip))
        if expected_mac is None or proposed_mac == expected_mac:
            return False

        if not state.attack_detected:
            started_at = (
                state.attack_started_at
                if state.attack_started_at is not None
                else state.virtual_time_seconds
            )
            state.attack_detected = True
            state.detection_time_seconds = max(
                0.0,
                state.virtual_time_seconds - started_at,
            )
        elapsed = max(
            0.0,
            state.virtual_time_seconds
            - (
                state.attack_started_at
                if state.attack_started_at is not None
                else state.virtual_time_seconds
            ),
        )
        state.events.append(
            SimulationEvent.create(
                SimulationEventType.ATTACK_DETECTED,
                f"Мониторинг обнаружил подмену {target_ip}: ожидался MAC "
                f"{expected_mac}, предложен {proposed_mac}; время обнаружения "
                f"{elapsed:.3f} с виртуального времени.",
            )
        )
        return True

    def get_detection_time(
        self,
        network: NetworkSimulator | None = None,
    ) -> float | None:
        """Вернуть виртуальное время обнаружения или None, если атака не обнаружена."""
        return self._resolve_network(network).state.detection_time_seconds

    def get_detection_status(
        self,
        network: NetworkSimulator | None = None,
    ) -> str:
        """Вернуть время обнаружения либо «Не обнаружена»."""
        detection_time = self.get_detection_time(network)
        if detection_time is None:
            return "Не обнаружена"
        return f"{detection_time:.3f} с"

    def _resolve_network(
        self,
        network: NetworkSimulator | None,
    ) -> NetworkSimulator:
        """Получить сеть из аргумента или связанного экземпляра."""
        target = network or self.network
        if target is None:
            raise ValueError("Для работы защиты необходимо передать NetworkSimulator")
        self.network = target
        return target

    @classmethod
    def _get_critical_mappings(
        cls,
        network: NetworkSimulator,
    ) -> dict[tuple[str, str], str]:
        """Получить корректные адреса клиента и шлюза из модели топологии."""
        node_macs = {node.ip_address: node.mac_address for node in network.get_nodes()}
        try:
            return {
                (cls.CLIENT_IP, cls.GATEWAY_IP): node_macs[cls.GATEWAY_IP],
                (cls.GATEWAY_IP, cls.CLIENT_IP): node_macs[cls.CLIENT_IP],
            }
        except KeyError as error:
            raise ValueError(
                "Для защиты в топологии должны присутствовать клиент и шлюз"
            ) from error

    @staticmethod
    def _release_static_entries(network: NetworkSimulator) -> None:
        """Снять установленный защитой статический флаг, сохранив верную пару."""
        state = network.state
        for (table_ip, target_ip), original_entry in state.protected_original_entries.items():
            state.get_arp_table(table_ip).restore_entry(original_entry)
        state.protected_original_entries.clear()

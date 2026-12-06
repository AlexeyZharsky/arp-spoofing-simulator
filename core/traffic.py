"""Генерация виртуальных пакетов и расчёт маршрутов в модели сети."""

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.network import NetworkSimulator


@dataclass(frozen=True)
class VirtualPacket:
    """Пакет симуляции с виртуальным временем и последовательностью узлов."""

    packet_id: int
    simulation_time: float
    source_ip: str
    destination_ip: str
    route: tuple[str, ...]

    @property
    def passed_through_attacker(self) -> bool:
        """Указать, включён ли узел атакующего в рассчитанный маршрут."""
        return "192.168.1.5" in self.route


@dataclass(frozen=True)
class TrafficEvent:
    """Совместимая модель события трафика для будущего журнала."""

    source_ip: str
    destination_ip: str
    created_at: datetime
    description: str = "Событие симуляции"


class TrafficGenerator:
    """Создаёт пакеты только в памяти, используя актуальное состояние сети."""

    DEFAULT_PACKET_COUNT = 10
    CLIENT_IP = "192.168.1.10"
    SERVER_IP = "8.8.8.8"

    def __init__(
        self,
        network: "NetworkSimulator | None" = None,
        packet_interval_seconds: float = 0.01,
    ) -> None:
        """Настроить генератор и детерминированный интервал виртуального времени."""
        if packet_interval_seconds < 0:
            raise ValueError("Интервал пакетов не может быть отрицательным")
        self.network = network
        self.packet_interval_seconds = packet_interval_seconds

    def generate_packets(
        self,
        count: int = DEFAULT_PACKET_COUNT,
        network: "NetworkSimulator | None" = None,
        source_ip: str = CLIENT_IP,
        destination_ip: str = SERVER_IP,
    ) -> tuple[VirtualPacket, ...]:
        """Создать заданное положительное целое число пакетов симуляции."""
        if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
            raise ValueError("Количество пакетов должно быть положительным целым числом")
        simulation = self._resolve_network(network)
        known_ips = {node.ip_address for node in simulation.get_nodes()}
        if source_ip not in known_ips:
            raise ValueError(f"Неизвестный исходный узел: {source_ip}")
        if destination_ip not in known_ips:
            raise ValueError(f"Неизвестный узел назначения: {destination_ip}")

        packets: list[VirtualPacket] = []
        for _ in range(count):
            route = self._calculate_route(simulation, source_ip, destination_ip)
            packet = VirtualPacket(
                packet_id=simulation.state.next_packet_id,
                simulation_time=simulation.state.virtual_time_seconds,
                source_ip=source_ip,
                destination_ip=destination_ip,
                route=route,
            )
            simulation.state.next_packet_id += 1
            simulation.state.packets.append(packet)
            packets.append(packet)
            simulation.state.advance_time(self.packet_interval_seconds)
        return tuple(packets)

    def send_default_batch(
        self,
        network: "NetworkSimulator | None" = None,
    ) -> tuple[VirtualPacket, ...]:
        """Создать стандартную партию из десяти виртуальных пакетов."""
        return self.generate_packets(self.DEFAULT_PACKET_COUNT, network)

    def _resolve_network(
        self,
        network: "NetworkSimulator | None",
    ) -> "NetworkSimulator":
        """Получить сетевую модель из аргумента или экземпляра генератора."""
        simulation = network or self.network
        if simulation is None:
            raise ValueError("Для генерации трафика необходимо передать NetworkSimulator")
        self.network = simulation
        return simulation

    @staticmethod
    def _calculate_route(
        network: "NetworkSimulator",
        source_ip: str,
        destination_ip: str,
    ) -> tuple[str, ...]:
        """Пройти виртуальные следующие узлы до назначения, отклоняя циклы."""
        route = [source_ip]
        current_ip = source_ip
        visited = {source_ip}
        max_hops = len(network.get_nodes())

        while current_ip != destination_ip:
            if network.topology.is_layer2_reachable(current_ip, destination_ip):
                next_ip = destination_ip
            else:
                next_ip = network.get_next_hop(current_ip, destination_ip)
            if next_ip is None:
                raise ValueError(
                    f"Нет виртуального маршрута от {current_ip} до {destination_ip}"
                )
            if next_ip in visited:
                raise ValueError(f"Обнаружен цикл виртуальной маршрутизации: {next_ip}")
            route.append(next_ip)
            visited.add(next_ip)
            current_ip = next_ip
            if len(route) > max_hops:
                raise ValueError("Виртуальный маршрут превышает число узлов сети")
        return tuple(route)

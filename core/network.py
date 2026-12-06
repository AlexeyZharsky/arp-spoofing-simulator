"""Модели узлов, топологии и состояния виртуальной сети."""

from dataclasses import dataclass, field

from core.arp_table import ArpEntry, ArpTable
from core.events import AttackResult, SimulationEvent
from core.traffic import VirtualPacket


@dataclass(frozen=True)
class NetworkNode:
    """Узел виртуальной сети с демонстрационными адресами."""

    name: str
    ip_address: str
    mac_address: str


@dataclass
class NetworkTopology:
    """Описание узлов, общих L2-сегментов и маршрутов симуляции."""

    nodes: list[NetworkNode] = field(default_factory=list)
    layer2_segments: dict[str, tuple[str, ...]] = field(default_factory=dict)
    routes: dict[str, str] = field(default_factory=dict)

    def add_node(self, node: NetworkNode) -> None:
        """Добавить узел с уникальными IP- и MAC-адресами."""
        if any(existing.ip_address == node.ip_address for existing in self.nodes):
            raise ValueError(f"IP-адрес уже используется: {node.ip_address}")
        if any(existing.mac_address == node.mac_address for existing in self.nodes):
            raise ValueError(f"MAC-адрес уже используется: {node.mac_address}")
        self.nodes.append(node)

    def get_nodes(self) -> tuple[NetworkNode, ...]:
        """Вернуть неизменяемый снимок узлов."""
        return tuple(self.nodes)

    def is_layer2_reachable(self, source_ip: str, destination_ip: str) -> bool:
        """Проверить, находятся ли узлы в одном виртуальном L2-сегменте."""
        return any(
            source_ip in members and destination_ip in members
            for members in self.layer2_segments.values()
        )

    def get_next_hop(self, source_ip: str, destination_ip: str) -> str | None:
        """Определить непосредственный IP следующего узла по виртуальной топологии."""
        if self.is_layer2_reachable(source_ip, destination_ip):
            return destination_ip
        configured_gateway = self.routes.get(destination_ip)
        if configured_gateway is not None:
            return configured_gateway
        return None


@dataclass
class SimulationState:
    """Единственное изменяемое состояние ARP-таблиц и ролей симуляции."""

    arp_tables: dict[str, ArpTable] = field(default_factory=dict)
    attacker_active: bool = False
    defender_enabled: bool = False
    defender_mode: str = "off"
    is_running: bool = False
    events: list[SimulationEvent] = field(default_factory=list)
    last_attack_result: AttackResult | None = None
    attack_original_entries: dict[tuple[str, str], ArpEntry] = field(default_factory=dict)
    protected_original_entries: dict[tuple[str, str], ArpEntry] = field(default_factory=dict)
    known_arp_mappings: dict[tuple[str, str], str] = field(default_factory=dict)
    attack_started_at: float | None = None
    attack_detected: bool = False
    detection_time_seconds: float | None = None
    virtual_time_seconds: float = 0.0
    spoof_attempt_interval_seconds: float = 0.1
    packets: list[VirtualPacket] = field(default_factory=list)
    next_packet_id: int = 1

    def advance_time(self, seconds: float) -> None:
        """Передвинуть воспроизводимые виртуальные часы симуляции."""
        if seconds < 0:
            raise ValueError("Виртуальное время нельзя переводить назад")
        self.virtual_time_seconds += seconds

    def get_arp_table(self, node_ip: str) -> ArpTable:
        """Получить ARP-таблицу узла или сообщить, что узел неизвестен."""
        try:
            return self.arp_tables[node_ip]
        except KeyError as error:
            raise KeyError(f"Для узла {node_ip} нет ARP-таблицы") from error


@dataclass(init=False)
class NetworkSimulator:
    """Управляет виртуальной топологией и сбрасываемым состоянием."""

    topology: NetworkTopology = field(default_factory=NetworkTopology)
    state: SimulationState = field(default_factory=SimulationState)
    _initial_nodes: tuple[NetworkNode, ...] = field(init=False, repr=False)
    _initial_segments: dict[str, tuple[str, ...]] = field(init=False, repr=False)
    _initial_routes: dict[str, str] = field(init=False, repr=False)
    _initial_tables: dict[str, tuple[ArpEntry, ...]] = field(init=False, repr=False)

    def __init__(
        self,
        nodes: list[NetworkNode] | None = None,
        *,
        topology: NetworkTopology | None = None,
        state: SimulationState | None = None,
    ) -> None:
        """Создать симулятор, сохраняя прежний конструктор со списком узлов."""
        if nodes is not None and topology is not None:
            raise ValueError("Передайте либо nodes, либо topology, но не оба значения")
        self.topology = topology or NetworkTopology(nodes=list(nodes or ()))
        self.state = state if state is not None else SimulationState()
        self.__post_init__()

    def __post_init__(self) -> None:
        """Сохранить исходный снимок, к которому возвращает reset."""
        self._initial_nodes = self.topology.get_nodes()
        self._initial_segments = dict(self.topology.layer2_segments)
        self._initial_routes = dict(self.topology.routes)
        self._initial_tables = {
            node_ip: table.get_entries()
            for node_ip, table in self.state.arp_tables.items()
        }

    @property
    def nodes(self) -> list[NetworkNode]:
        """Обеспечить совместимый доступ к узлам через модель сети."""
        return self.topology.nodes

    def add_node(self, node: NetworkNode) -> None:
        """Добавить узел в топологию и создать для него пустую ARP-таблицу."""
        self.topology.add_node(node)
        self.state.arp_tables.setdefault(node.ip_address, ArpTable())

    def get_nodes(self) -> tuple[NetworkNode, ...]:
        """Вернуть снимок узлов для представлений интерфейса."""
        return self.topology.get_nodes()

    def get_next_hop(self, source_ip: str, destination_ip: str) -> str | None:
        """Вернуть следующий виртуальный узел с учётом успешного MITM."""
        normal_next_hop = self.topology.get_next_hop(source_ip, destination_ip)
        if (
            self.state.attacker_active
            and source_ip == "192.168.1.10"
            and normal_next_hop == "192.168.1.1"
            and self._has_active_arp_mitm()
        ):
            return "192.168.1.5"
        return normal_next_hop

    def _has_active_arp_mitm(self) -> bool:
        """Проверить, что обе виртуальные ARP-записи указывают на атакующего."""
        client_entry = self.state.get_arp_table("192.168.1.10").get_entry("192.168.1.1")
        gateway_entry = self.state.get_arp_table("192.168.1.1").get_entry("192.168.1.10")
        return (
            client_entry is not None
            and client_entry.mac_address == "CC:CC:CC:CC:CC"
            and gateway_entry is not None
            and gateway_entry.mac_address == "CC:CC:CC:CC:CC"
        )

    def reset(self) -> None:
        """Полностью восстановить топологию, ARP-таблицы и флаги симуляции."""
        self.topology.nodes[:] = self._initial_nodes
        self.topology.layer2_segments.clear()
        self.topology.layer2_segments.update(self._initial_segments)
        self.topology.routes.clear()
        self.topology.routes.update(self._initial_routes)

        for node_ip in tuple(self.state.arp_tables):
            if node_ip not in self._initial_tables:
                del self.state.arp_tables[node_ip]
        for node_ip, entries in self._initial_tables.items():
            table = self.state.arp_tables.get(node_ip)
            if table is None:
                self.state.arp_tables[node_ip] = ArpTable()
                table = self.state.arp_tables[node_ip]
            table.restore(entries)

        self.state.attacker_active = False
        self.state.defender_enabled = False
        self.state.defender_mode = "off"
        self.state.is_running = False
        self.state.events.clear()
        self.state.last_attack_result = None
        self.state.attack_original_entries.clear()
        self.state.protected_original_entries.clear()
        self.state.known_arp_mappings.clear()
        self.state.attack_started_at = None
        self.state.attack_detected = False
        self.state.detection_time_seconds = None
        self.state.virtual_time_seconds = 0.0
        self.state.packets.clear()
        self.state.next_packet_id = 1


def create_demo_network() -> NetworkSimulator:
    """Создать исходную топологию клиент—шлюз—атакующий и сервер за шлюзом."""
    client = NetworkNode("Клиент", "192.168.1.10", "AA:AA:AA:AA:AA")
    gateway = NetworkNode("Шлюз", "192.168.1.1", "BB:BB:BB:BB:BB")
    attacker = NetworkNode("Атакующий", "192.168.1.5", "CC:CC:CC:CC:CC")
    server = NetworkNode("Сервер", "8.8.8.8", "DD:DD:DD:DD:DD")

    topology = NetworkTopology(
        nodes=[client, gateway, attacker, server],
        layer2_segments={
            "локальная сеть": (client.ip_address, gateway.ip_address, attacker.ip_address),
            "внешняя сеть": (gateway.ip_address, server.ip_address),
        },
        routes={server.ip_address: gateway.ip_address},
    )
    state = SimulationState(
        arp_tables={
            client.ip_address: ArpTable(
                {gateway.ip_address: ArpEntry(gateway.ip_address, gateway.mac_address)}
            ),
            gateway.ip_address: ArpTable(
                {
                    client.ip_address: ArpEntry(client.ip_address, client.mac_address),
                    server.ip_address: ArpEntry(server.ip_address, server.mac_address),
                }
            ),
            attacker.ip_address: ArpTable(),
            server.ip_address: ArpTable(
                {gateway.ip_address: ArpEntry(gateway.ip_address, gateway.mac_address)}
            ),
        }
    )
    return NetworkSimulator(topology=topology, state=state)

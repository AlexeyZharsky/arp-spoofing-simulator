"""Тесты модели виртуальной сети."""

import unittest

from core.network import NetworkNode, NetworkSimulator, create_demo_network


class NetworkSimulatorTests(unittest.TestCase):
    """Проверки изолированного контейнера узлов."""

    def test_add_node_and_get_snapshot(self) -> None:
        """Узел добавляется в сеть и доступен через снимок."""
        network = NetworkSimulator()
        node = NetworkNode("Узел", "192.168.1.2", "02:00:00:00:00:02")
        network.add_node(node)
        self.assertEqual(network.get_nodes(), (node,))

    def test_existing_nodes_constructor_remains_supported(self) -> None:
        """Сохраняется прежний способ создания сети со списком узлов."""
        node = NetworkNode("Узел", "192.168.1.2", "02:00:00:00:00:02")
        network = NetworkSimulator(nodes=[node])
        self.assertEqual(network.get_nodes(), (node,))

    def test_duplicate_ip_is_rejected(self) -> None:
        """Дублирование IP-адреса обнаруживается явно."""
        network = create_demo_network()
        with self.assertRaises(ValueError):
            network.add_node(NetworkNode("Дубликат", "192.168.1.1", "02:00:00:00:00:FF"))

    def test_demo_network_has_required_nodes_and_initial_arp_entries(self) -> None:
        """Демонстрационная сеть содержит заданные узлы и исходные записи."""
        network = create_demo_network()
        nodes = {node.name: node for node in network.get_nodes()}

        self.assertEqual(len(nodes), 4)
        self.assertEqual(
            (nodes["Клиент"].ip_address, nodes["Клиент"].mac_address),
            ("192.168.1.10", "AA:AA:AA:AA:AA"),
        )
        self.assertEqual(
            (nodes["Шлюз"].ip_address, nodes["Шлюз"].mac_address),
            ("192.168.1.1", "BB:BB:BB:BB:BB"),
        )
        self.assertEqual(
            (nodes["Атакующий"].ip_address, nodes["Атакующий"].mac_address),
            ("192.168.1.5", "CC:CC:CC:CC:CC"),
        )
        self.assertEqual(
            (nodes["Сервер"].ip_address, nodes["Сервер"].mac_address),
            ("8.8.8.8", "DD:DD:DD:DD:DD"),
        )

        client_table = network.state.get_arp_table(nodes["Клиент"].ip_address)
        gateway_table = network.state.get_arp_table(nodes["Шлюз"].ip_address)
        self.assertEqual(
            client_table.get_entry(nodes["Шлюз"].ip_address).mac_address,
            nodes["Шлюз"].mac_address,
        )
        self.assertEqual(
            gateway_table.get_entry(nodes["Клиент"].ip_address).mac_address,
            nodes["Клиент"].mac_address,
        )

    def test_server_is_reached_through_gateway_not_directly_on_layer_two(self) -> None:
        """Клиент использует шлюз для сервера во внешнем L2-сегменте."""
        network = create_demo_network()
        topology = network.topology

        self.assertFalse(topology.is_layer2_reachable("192.168.1.10", "8.8.8.8"))
        self.assertEqual(topology.get_next_hop("192.168.1.10", "8.8.8.8"), "192.168.1.1")
        self.assertIsNone(topology.get_next_hop("192.168.1.10", "203.0.113.1"))

    def test_reset_restores_all_initial_network_state(self) -> None:
        """Сброс восстанавливает топологию, ARP-таблицы и флаги."""
        network = create_demo_network()
        initial_nodes = network.get_nodes()
        client_table = network.state.get_arp_table("192.168.1.10")
        gateway_table = network.state.get_arp_table("192.168.1.1")
        initial_client_entries = client_table.get_entries()
        initial_gateway_entries = gateway_table.get_entries()

        client_table.update_dynamic("192.168.1.1", "FF:FF:FF:FF:FF")
        gateway_table.clear()
        network.state.attacker_active = True
        network.state.defender_enabled = True
        network.state.is_running = True
        network.topology.routes.clear()
        network.add_node(NetworkNode("Временный", "192.168.1.99", "EE:EE:EE:EE:EE"))

        network.reset()

        self.assertEqual(network.get_nodes(), initial_nodes)
        self.assertEqual(client_table.get_entries(), initial_client_entries)
        self.assertEqual(gateway_table.get_entries(), initial_gateway_entries)
        self.assertEqual(network.topology.routes, {"8.8.8.8": "192.168.1.1"})
        self.assertFalse(network.state.attacker_active)
        self.assertFalse(network.state.defender_enabled)
        self.assertFalse(network.state.is_running)
        self.assertNotIn("192.168.1.99", network.state.arp_tables)

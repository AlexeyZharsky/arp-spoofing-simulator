"""Тесты виртуального генератора пакетов."""

import unittest

from core.attacker import Attacker
from core.defender import Defender, DefenderMode
from core.network import create_demo_network
from core.traffic import TrafficGenerator


class TrafficGeneratorTests(unittest.TestCase):
    """Проверки детерминированной генерации и маршрутизации."""

    def setUp(self) -> None:
        """Создать новую виртуальную сеть для каждого сценария."""
        self.network = create_demo_network()
        self.generator = TrafficGenerator(self.network)

    def test_default_batch_contains_ten_normal_route_packets(self) -> None:
        """Партия по умолчанию содержит десять пакетов без атаки."""
        packets = self.generator.send_default_batch()

        self.assertEqual(len(packets), 10)
        self.assertEqual(
            packets[0].route,
            ("192.168.1.10", "192.168.1.1", "8.8.8.8"),
        )
        self.assertEqual(packets[0].packet_id, 1)
        self.assertEqual(packets[-1].packet_id, 10)
        self.assertEqual(packets[0].simulation_time, 0.0)
        self.assertEqual(packets[-1].simulation_time, 0.09)

    def test_successful_attack_routes_packets_through_attacker(self) -> None:
        """При активной MITM все новые маршруты включают атакующего."""
        Attacker().start(self.network)

        packets = self.generator.generate_packets(3)

        expected_route = (
            "192.168.1.10",
            "192.168.1.5",
            "192.168.1.1",
            "8.8.8.8",
        )
        self.assertTrue(all(packet.route == expected_route for packet in packets))
        self.assertTrue(all(packet.passed_through_attacker for packet in packets))

    def test_blocked_attack_keeps_normal_route(self) -> None:
        """При блокировке подмены пакеты идут от клиента через шлюз к серверу."""
        Defender(self.network).enable(mode=DefenderMode.COMBINED)
        Attacker().start(self.network)

        packets = self.generator.generate_packets(2)

        self.assertTrue(
            all(
                packet.route == ("192.168.1.10", "192.168.1.1", "8.8.8.8")
                for packet in packets
            )
        )

    def test_stopped_attack_routes_new_packets_normally(self) -> None:
        """После остановки атаки последующие пакеты больше не идут через атакующего."""
        attacker = Attacker()
        attacker.start(self.network)
        intercepted_packets = self.generator.generate_packets(2)
        attacker.stop(self.network)

        new_packets = self.generator.generate_packets(2)

        self.assertTrue(all(packet.passed_through_attacker for packet in intercepted_packets))
        self.assertTrue(all(not packet.passed_through_attacker for packet in new_packets))

    def test_only_positive_integer_counts_are_accepted(self) -> None:
        """Нулевые, отрицательные и нецелые количества не принимаются."""
        for count in (0, -1, 1.5, True, "10"):
            with self.subTest(count=count), self.assertRaises(ValueError):
                self.generator.generate_packets(count)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()

"""Тесты внутрипроцессной симуляции ARP-спуфинга."""

import unittest

from core.arp_table import ArpEntry
from core.attacker import Attacker
from core.defender import Defender, DefenderMode
from core.events import AttackStatus, SimulationEventType
from core.network import create_demo_network


class AttackerTests(unittest.TestCase):
    """Проверки атаки, отката и событий симуляции."""

    def setUp(self) -> None:
        """Создать исходную сеть и контроллер роли атакующего."""
        self.network = create_demo_network()
        self.attacker = Attacker()

    def test_attack_without_defense_poison_both_tables_and_routes_through_attacker(self) -> None:
        """Обе динамические записи меняются, клиентский маршрут идёт через атакующего."""
        result = self.attacker.start(self.network)

        self.assertEqual(result.status, AttackStatus.SUCCESS)
        self.assertTrue(result.success)
        self.assertTrue(self.attacker.is_active(self.network))
        self.assertEqual(self.attacker.get_state(self.network), AttackStatus.ACTIVE)
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.10")
            .get_entry("192.168.1.1").mac_address,
            "CC:CC:CC:CC:CC",
        )
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.1")
            .get_entry("192.168.1.10").mac_address,
            "CC:CC:CC:CC:CC",
        )
        self.assertEqual(self.network.get_next_hop("192.168.1.10", "8.8.8.8"), "192.168.1.5")
        self.assertEqual(
            [event.event_type for event in self.network.state.events],
            [
                SimulationEventType.ATTACK_STARTED,
                SimulationEventType.SPOOF_ATTEMPT,
                SimulationEventType.SPOOF_SUCCEEDED,
                SimulationEventType.SPOOF_ATTEMPT,
                SimulationEventType.SPOOF_SUCCEEDED,
            ],
        )

    def test_repeated_start_is_idempotent(self) -> None:
        """Повторный запуск не дублирует события и сохраняет успешную атаку."""
        first_result = self.attacker.start(self.network)
        event_count = len(self.network.state.events)

        repeated_result = self.attacker.start(self.network)

        self.assertTrue(first_result.success)
        self.assertTrue(repeated_result.success)
        self.assertEqual(repeated_result.status, AttackStatus.ALREADY_ACTIVE)
        self.assertEqual(len(self.network.state.events), event_count)
        self.assertTrue(self.attacker.is_active(self.network))

    def test_stop_restores_original_entries_and_normal_route(self) -> None:
        """Остановка восстанавливает ARP-снимки и обычный маршрут через шлюз."""
        self.attacker.start(self.network)

        result = self.attacker.stop(self.network)

        self.assertEqual(result.status, AttackStatus.STOPPED)
        self.assertTrue(result.success)
        self.assertFalse(self.attacker.is_active(self.network))
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.10")
            .get_entry("192.168.1.1").mac_address,
            "BB:BB:BB:BB:BB",
        )
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.1")
            .get_entry("192.168.1.10").mac_address,
            "AA:AA:AA:AA:AA",
        )
        self.assertEqual(self.network.get_next_hop("192.168.1.10", "8.8.8.8"), "192.168.1.1")
        self.assertEqual(
            self.network.state.events[-1].event_type,
            SimulationEventType.ATTACK_FINISHED,
        )

    def test_partial_spoof_is_rolled_back_when_one_entry_is_static(self) -> None:
        """Успешная первая подмена откатывается, если вторая запись статическая."""
        gateway_table = self.network.state.get_arp_table("192.168.1.1")
        gateway_table.add_static_entry(
            ArpEntry("192.168.1.10", "AA:AA:AA:AA:AA", is_static=True)
        )

        result = self.attacker.start(self.network)

        self.assertEqual(result.status, AttackStatus.BLOCKED)
        self.assertFalse(result.success)
        self.assertFalse(self.attacker.is_active(self.network))
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.10")
            .get_entry("192.168.1.1").mac_address,
            "BB:BB:BB:BB:BB",
        )
        self.assertEqual(self.network.get_next_hop("192.168.1.10", "8.8.8.8"), "192.168.1.1")
        self.assertIn(
            SimulationEventType.ATTACK_BLOCKED,
            [event.event_type for event in self.network.state.events],
        )
        self.assertEqual(
            self.network.state.events[-1].event_type,
            SimulationEventType.ATTACK_FINISHED,
        )

    def test_enabled_defense_blocks_both_spoof_attempts(self) -> None:
        """Включённая защита отклоняет подмены без изменения исходных таблиц."""
        Defender(self.network).enable(mode=DefenderMode.COMBINED)

        result = self.attacker.start(self.network)

        self.assertEqual(result.status, AttackStatus.BLOCKED)
        self.assertFalse(self.attacker.is_active(self.network))
        self.assertEqual(self.network.get_next_hop("192.168.1.10", "8.8.8.8"), "192.168.1.1")
        self.assertEqual(
            sum(event.event_type is SimulationEventType.ATTACK_BLOCKED
                for event in self.network.state.events),
            2,
        )

    def test_network_reset_stops_attack_and_clears_result_and_events(self) -> None:
        """Сброс сети прекращает атаку и возвращает все записи к исходным."""
        self.attacker.start(self.network)

        self.network.reset()

        self.assertFalse(self.attacker.is_active(self.network))
        self.assertEqual(self.attacker.get_state(self.network), AttackStatus.INACTIVE)
        self.assertIsNone(self.attacker.get_result(self.network))
        self.assertEqual(self.network.state.events, [])
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.10")
            .get_entry("192.168.1.1").mac_address,
            "BB:BB:BB:BB:BB",
        )
        self.assertEqual(self.network.get_next_hop("192.168.1.10", "8.8.8.8"), "192.168.1.1")


if __name__ == "__main__":
    unittest.main()

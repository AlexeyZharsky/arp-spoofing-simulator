"""Тесты виртуальных режимов защиты ARP."""

import unittest

from core.arp_table import ArpEntry
from core.attacker import Attacker
from core.defender import Defender, DefenderMode
from core.events import AttackStatus, SimulationEventType
from core.network import create_demo_network


class DefenderTests(unittest.TestCase):
    """Проверки статической защиты, мониторинга и их сочетания."""

    def setUp(self) -> None:
        """Подготовить чистую сеть с атакующим и защитой."""
        self.network = create_demo_network()
        self.defender = Defender(self.network)
        self.attacker = Attacker()

    def test_enable_and_disable_are_reflected_in_simulation_state(self) -> None:
        """Включение/выключение защиты отражается в едином состоянии модели."""
        self.assertFalse(self.defender.is_enabled)
        self.defender.enable(mode=DefenderMode.MONITORING)
        self.assertTrue(self.defender.is_enabled)
        self.assertEqual(self.defender.mode, DefenderMode.MONITORING)
        self.defender.disable()
        self.assertFalse(self.defender.is_enabled)
        self.assertEqual(self.defender.mode, DefenderMode.OFF)

    def test_static_mode_blocks_spoof_and_keeps_correct_arp_mappings(self) -> None:
        """Статический режим не допускает изменения критичных соответствий."""
        self.defender.enable(mode=DefenderMode.STATIC)

        result = self.attacker.start(self.network)

        self.assertEqual(result.status, AttackStatus.BLOCKED)
        self.assertFalse(result.success)
        self.assertFalse(result.detected)
        self.assertIsNone(result.detection_time_seconds)
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.10")
            .get_entry("192.168.1.1"),
            ArpEntry("192.168.1.1", "BB:BB:BB:BB:BB", is_static=True),
        )
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.1")
            .get_entry("192.168.1.10"),
            ArpEntry("192.168.1.10", "AA:AA:AA:AA:AA", is_static=True),
        )
        self.assertEqual(self.defender.get_detection_status(), "Не обнаружена")
        self.assertNotIn(
            SimulationEventType.ATTACK_DETECTED,
            [event.event_type for event in self.network.state.events],
        )

    def test_monitoring_mode_detects_attack_but_does_not_block_it(self) -> None:
        """Мониторинг регистрирует подозрительные MAC, сохраняя результат атаки."""
        self.defender.enable(mode=DefenderMode.MONITORING)

        result = self.attacker.start(self.network)

        self.assertEqual(result.status, AttackStatus.SUCCESS)
        self.assertTrue(result.success)
        self.assertTrue(result.detected)
        self.assertEqual(result.detection_time_seconds, 0.1)
        self.assertEqual(self.defender.get_detection_time(), 0.1)
        self.assertEqual(self.defender.get_detection_status(), "0.100 с")
        self.assertEqual(
            self.network.state.get_arp_table("192.168.1.10")
            .get_entry("192.168.1.1").mac_address,
            "CC:CC:CC:CC:CC",
        )
        self.assertEqual(
            sum(
                event.event_type is SimulationEventType.ATTACK_DETECTED
                for event in self.network.state.events
            ),
            2,
        )
        detection_messages = [
            event.message
            for event in self.network.state.events
            if event.event_type is SimulationEventType.ATTACK_DETECTED
        ]
        self.assertIn("0.100 с", detection_messages[0])
        self.assertIn("0.200 с", detection_messages[1])

    def test_combined_mode_detects_and_blocks_without_mutating_arp_state(self) -> None:
        """Комбинированный режим обнаруживает обе попытки и блокирует подмену."""
        self.defender.enable(mode=DefenderMode.COMBINED)

        result = self.attacker.start(self.network)

        self.assertEqual(result.status, AttackStatus.BLOCKED)
        self.assertFalse(result.success)
        self.assertTrue(result.detected)
        self.assertEqual(result.detection_time_seconds, 0.1)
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
        event_types = [event.event_type for event in self.network.state.events]
        self.assertIn(SimulationEventType.ATTACK_DETECTED, event_types)
        self.assertIn(SimulationEventType.ATTACK_BLOCKED, event_types)
        self.assertEqual(
            self.defender.get_detection_status(),
            "0.100 с",
        )

    def test_static_entry_cannot_be_changed_by_dynamic_arp_update(self) -> None:
        """Обычное динамическое обновление не изменяет защищённую запись."""
        self.defender.enable(mode=DefenderMode.STATIC)
        table = self.network.state.get_arp_table("192.168.1.10")

        self.assertFalse(table.update_dynamic("192.168.1.1", "CC:CC:CC:CC:CC"))
        self.assertEqual(
            table.get_entry("192.168.1.1").mac_address,
            "BB:BB:BB:BB:BB",
        )

    def test_monitoring_off_reports_not_detected_instead_of_fake_time(self) -> None:
        """Без мониторинга время обнаружения отсутствует, а статус явный."""
        result = self.attacker.start(self.network)

        self.assertTrue(result.success)
        self.assertFalse(result.detected)
        self.assertIsNone(result.detection_time_seconds)
        self.assertIsNone(self.defender.get_detection_time())
        self.assertEqual(self.defender.get_detection_status(), "Не обнаружена")

    def test_reset_and_repeated_experiment_reproduce_detection_time(self) -> None:
        """Сброс очищает результат, а повторный прогон даёт то же виртуальное время."""
        self.defender.enable(mode=DefenderMode.COMBINED)
        first_result = self.attacker.start(self.network)
        self.assertEqual(first_result.detection_time_seconds, 0.1)

        self.network.reset()
        self.assertEqual(self.defender.mode, DefenderMode.OFF)
        self.assertEqual(self.defender.get_detection_status(), "Не обнаружена")

        self.defender.enable(mode=DefenderMode.COMBINED)
        second_result = self.attacker.start(self.network)

        self.assertEqual(second_result.status, AttackStatus.BLOCKED)
        self.assertTrue(second_result.detected)
        self.assertEqual(second_result.detection_time_seconds, 0.1)

    def test_reconfiguring_protection_removes_old_static_flags(self) -> None:
        """Переход со статического режима на мониторинг снимает его блокировки."""
        self.defender.enable(mode=DefenderMode.STATIC)
        self.defender.enable(mode=DefenderMode.MONITORING)

        result = self.attacker.start(self.network)

        self.assertEqual(result.status, AttackStatus.SUCCESS)
        self.assertTrue(result.detected)
        self.assertFalse(
            self.network.state.get_arp_table("192.168.1.10")
            .get_entry("192.168.1.1").is_static
        )


if __name__ == "__main__":
    unittest.main()

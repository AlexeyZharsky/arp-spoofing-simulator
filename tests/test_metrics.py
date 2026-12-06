"""Тесты накопления метрик."""

import unittest

from core.attacker import Attacker
from core.defender import Defender, DefenderMode
from core.metrics import SimulationMetrics
from core.network import create_demo_network
from core.traffic import TrafficGenerator


class SimulationMetricsTests(unittest.TestCase):
    """Проверки учёта событий и признаков."""

    def test_record_event_updates_counters(self) -> None:
        """Событие обновляет общий счётчик и выбранные признаки."""
        metrics = SimulationMetrics()
        metrics.record_event(suspicious=True, blocked=True)
        metrics.record_event()
        self.assertEqual(metrics.events_total, 2)
        self.assertEqual(metrics.suspicious_events, 1)
        self.assertEqual(metrics.blocked_events, 1)

    def test_zero_packets_have_zero_interception_percentage(self) -> None:
        """При пустой симуляции процент равен нулю без деления на ноль."""
        metrics = SimulationMetrics(create_demo_network()).get_snapshot()

        self.assertEqual(metrics.packets_sent, 0)
        self.assertEqual(metrics.packets_intercepted, 0)
        self.assertEqual(metrics.interception_percentage, 0.0)
        self.assertEqual(metrics.detection_time_display, "Не обнаружена")

    def test_partial_interception_is_calculated_from_actual_routes(self) -> None:
        """Счётчик и процент отражают фактически рассчитанные маршруты."""
        network = create_demo_network()
        generator = TrafficGenerator(network)
        generator.generate_packets(2)
        Attacker().start(network)
        generator.generate_packets(2)

        metrics = SimulationMetrics(network).get_snapshot()

        self.assertEqual(metrics.packets_sent, 4)
        self.assertEqual(metrics.packets_intercepted, 2)
        self.assertEqual(metrics.interception_percentage, 50.0)
        self.assertEqual(metrics.arp_spoof_attempts, 2)
        self.assertEqual(metrics.attack_status, "Активна")

    def test_full_interception_is_calculated_from_actual_routes(self) -> None:
        """Все пакеты после успешной атаки проходят через атакующего."""
        network = create_demo_network()
        Attacker().start(network)
        packets = TrafficGenerator(network).send_default_batch()

        metrics = SimulationMetrics(network).get_snapshot()

        self.assertEqual(len(packets), 10)
        self.assertEqual(metrics.packets_sent, 10)
        self.assertEqual(metrics.packets_intercepted, 10)
        self.assertEqual(metrics.interception_percentage, 100.0)

    def test_metrics_count_attempts_detections_and_blocks_from_events(self) -> None:
        """Метрики защиты берутся из записанных событий, а не констант."""
        network = create_demo_network()
        Defender(network).enable(mode=DefenderMode.COMBINED)
        Attacker().start(network)

        metrics = SimulationMetrics(network).get_snapshot()

        self.assertEqual(metrics.arp_spoof_attempts, 2)
        self.assertEqual(metrics.detected_anomalies, 2)
        self.assertEqual(metrics.blocked_attempts, 2)
        self.assertEqual(metrics.detection_time_seconds, 0.1)
        self.assertEqual(metrics.attack_status, "Заблокирована")

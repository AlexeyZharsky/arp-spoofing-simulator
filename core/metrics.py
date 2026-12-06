"""Измеряемые и расчётные показатели симуляции."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from core.events import AttackStatus, SimulationEventType

if TYPE_CHECKING:
    from core.network import NetworkSimulator


@dataclass(frozen=True)
class MetricsSnapshot:
    """Неизменяемый снимок счётчиков и вычисляемых показателей."""

    packets_sent: int
    packets_intercepted: int
    interception_percentage: float
    arp_spoof_attempts: int
    detected_anomalies: int
    blocked_attempts: int
    detection_time_seconds: float | None
    attack_status: str

    @property
    def detection_time_display(self) -> str:
        """Вернуть время обнаружения или явно показать его отсутствие."""
        if self.detection_time_seconds is None:
            return "Не обнаружена"
        return f"{self.detection_time_seconds:.3f} с"


class SimulationMetrics:
    """Считает метрики по фактическим пакетам и событиям модели."""

    def __init__(self, network: "NetworkSimulator | None" = None) -> None:
        """Создать счётчик, опционально связанный с симуляцией."""
        self.network = network
        self._legacy_events_total = 0
        self._legacy_suspicious_events = 0
        self._legacy_blocked_events = 0

    @property
    def events_total(self) -> int:
        """Вернуть совместимый счётчик событий, добавленных через record_event."""
        if self.network is None:
            return self._legacy_events_total
        return len(self.network.state.events)

    @property
    def suspicious_events(self) -> int:
        """Вернуть число обнаружений либо legacy-счётчик без сетевой модели."""
        if self.network is None:
            return self._legacy_suspicious_events
        return self.get_snapshot().detected_anomalies

    @property
    def blocked_events(self) -> int:
        """Вернуть число блокировок либо legacy-счётчик без сетевой модели."""
        if self.network is None:
            return self._legacy_blocked_events
        return self.get_snapshot().blocked_attempts

    def record_event(self, suspicious: bool = False, blocked: bool = False) -> None:
        """Сохранить совместимость со старым автономным счётчиком событий."""
        self._legacy_events_total += 1
        if suspicious:
            self._legacy_suspicious_events += 1
        if blocked:
            self._legacy_blocked_events += 1

    def get_snapshot(
        self,
        network: "NetworkSimulator | None" = None,
    ) -> MetricsSnapshot:
        """Вычислить метрики из пакетов, событий и статуса сети."""
        simulation = network or self.network
        if simulation is None:
            raise ValueError("Для расчёта метрик необходимо передать NetworkSimulator")
        self.network = simulation

        packets = simulation.state.packets
        packets_sent = len(packets)
        packets_intercepted = sum(packet.passed_through_attacker for packet in packets)
        interception_percentage = (
            packets_intercepted / packets_sent * 100 if packets_sent else 0.0
        )
        event_types = [event.event_type for event in simulation.state.events]
        return MetricsSnapshot(
            packets_sent=packets_sent,
            packets_intercepted=packets_intercepted,
            interception_percentage=interception_percentage,
            arp_spoof_attempts=event_types.count(SimulationEventType.SPOOF_ATTEMPT),
            detected_anomalies=event_types.count(SimulationEventType.ATTACK_DETECTED),
            blocked_attempts=event_types.count(SimulationEventType.ATTACK_BLOCKED),
            detection_time_seconds=simulation.state.detection_time_seconds,
            attack_status=self._get_attack_status(simulation),
        )

    @staticmethod
    def _get_attack_status(network: "NetworkSimulator") -> str:
        """Отобразить актуальный статус атаки без подстановки условных метрик."""
        if network.state.attacker_active:
            return "Активна"
        result = network.state.last_attack_result
        if result is None:
            return "Не запущена"
        return {
            AttackStatus.SUCCESS: "Успешна",
            AttackStatus.ALREADY_ACTIVE: "Активна",
            AttackStatus.BLOCKED: "Заблокирована",
            AttackStatus.FAILED: "Не удалась",
            AttackStatus.STOPPED: "Остановлена",
            AttackStatus.INACTIVE: "Не активна",
            AttackStatus.ACTIVE: "Активна",
        }[result.status]

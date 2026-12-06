"""Типизированные события и результаты операций симуляции."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum


class SimulationEventType(str, Enum):
    """Тип события, предназначенного для журнала интерфейса."""

    ATTACK_STARTED = "attack_started"
    SPOOF_ATTEMPT = "spoof_attempt"
    SPOOF_SUCCEEDED = "spoof_succeeded"
    ATTACK_BLOCKED = "attack_blocked"
    ATTACK_DETECTED = "attack_detected"
    ATTACK_FINISHED = "attack_finished"


class AttackStatus(str, Enum):
    """Итог запуска или остановки виртуальной атаки."""

    ACTIVE = "active"
    SUCCESS = "success"
    BLOCKED = "blocked"
    FAILED = "failed"
    ALREADY_ACTIVE = "already_active"
    STOPPED = "stopped"
    INACTIVE = "inactive"


@dataclass(frozen=True)
class SimulationEvent:
    """Неизменяемая запись о действии внутри симуляции."""

    event_type: SimulationEventType
    message: str
    occurred_at: datetime

    @classmethod
    def create(cls, event_type: SimulationEventType, message: str) -> "SimulationEvent":
        """Создать событие с временной меткой UTC."""
        return cls(event_type, message, datetime.now(timezone.utc))


@dataclass(frozen=True)
class AttackResult:
    """Итог попытки изменить две ARP-записи в виртуальной сети."""

    status: AttackStatus
    success: bool
    message: str
    modified_entries: tuple[str, ...] = ()
    detected: bool = False
    detection_time_seconds: float | None = None

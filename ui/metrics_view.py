"""Представление сводных метрик."""

import tkinter as tk
from tkinter import ttk

from core.metrics import MetricsSnapshot


class MetricsView(ttk.Frame):
    """Отображает измеряемые и расчётные метрики симуляции."""

    def __init__(self, parent: tk.Misc) -> None:
        """Создать подписи показателей."""
        super().__init__(parent, style="Card.TFrame")
        self._values: dict[str, ttk.Label] = {}
        metrics = (
            ("packets_sent", "Пакетов отправлено"),
            ("packets_intercepted", "Прошло через атакующего"),
            ("interception_percentage", "Процент перехвата"),
            ("arp_spoof_attempts", "Попыток подмены ARP"),
            ("detected_anomalies", "Обнаружено аномалий"),
            ("blocked_attempts", "Заблокировано попыток"),
            ("detection_time", "Время обнаружения"),
            ("attack_status", "Статус атаки"),
        )
        for row, (key, title) in enumerate(metrics):
            ttk.Label(self, text=f"{title}:", style="Card.TLabel").grid(
                row=row,
                column=0,
                sticky=tk.W,
                pady=2,
            )
            value = ttk.Label(
                self,
                text="0"
                if key not in ("detection_time", "attack_status")
                else ("Не обнаружена" if key == "detection_time" else "Не запущена"),
                style="Card.TLabel",
            )
            value.grid(row=row, column=1, sticky=tk.W, padx=(8, 0), pady=2)
            self._values[key] = value

    def update_metrics(self, snapshot: MetricsSnapshot) -> None:
        """Обновить значения по снимку фактического состояния модели."""
        values = {
            "packets_sent": str(snapshot.packets_sent),
            "packets_intercepted": str(snapshot.packets_intercepted),
            "interception_percentage": f"{snapshot.interception_percentage:.1f}%",
            "arp_spoof_attempts": str(snapshot.arp_spoof_attempts),
            "detected_anomalies": str(snapshot.detected_anomalies),
            "blocked_attempts": str(snapshot.blocked_attempts),
            "detection_time": snapshot.detection_time_display,
            "attack_status": snapshot.attack_status,
        }
        for key, value in values.items():
            self._values[key].configure(text=value)

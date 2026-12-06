"""Отдельное окно графиков измеренных метрик симуляции."""

import tkinter as tk
from tkinter import ttk

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from core.metrics import MetricsSnapshot


class ChartsWindow(tk.Toplevel):
    """Показывает распределение маршрутов и события защиты."""

    def __init__(self, parent: tk.Misc, snapshot: MetricsSnapshot) -> None:
        """Построить графики из переданного снимка модели."""
        super().__init__(parent)
        self.title("Графики метрик симуляции")
        self.geometry("820x470")
        self.minsize(640, 380)
        self.configure(background="#f1f5f9")
        ttk.Label(
            self,
            text=(
                f"Перехват трафика: {snapshot.packets_intercepted} из "
                f"{snapshot.packets_sent} пакетов "
                f"({snapshot.interception_percentage:.1f}%)"
            ),
            padding=(14, 12),
            font=("Segoe UI", 11, "bold"),
        ).pack(anchor=tk.W)

        figure = Figure(figsize=(8, 4), dpi=100, facecolor="#f1f5f9")
        traffic_axis = figure.add_subplot(1, 2, 1)
        passed_normally = snapshot.packets_sent - snapshot.packets_intercepted
        traffic_axis.bar(
            ("Через атакующего", "Обычный маршрут"),
            (snapshot.packets_intercepted, passed_normally),
            color=("#dc2626", "#2563eb"),
            width=0.58,
        )
        traffic_axis.set_title("Маршруты пакетов", color="#172033")
        traffic_axis.set_ylabel("Количество")
        traffic_axis.set_ylim(bottom=0)
        traffic_axis.grid(axis="y", color="#dbe3ed", linewidth=0.8)
        traffic_axis.set_axisbelow(True)

        security_axis = figure.add_subplot(1, 2, 2)
        security_axis.bar(
            ("Попытки\nподмены", "Обнаружено", "Заблокировано"),
            (
                snapshot.arp_spoof_attempts,
                snapshot.detected_anomalies,
                snapshot.blocked_attempts,
            ),
            color=("#64748b", "#d97706", "#16a34a"),
            width=0.58,
        )
        security_axis.set_title("События защиты", color="#172033")
        security_axis.set_ylabel("Количество")
        security_axis.set_ylim(bottom=0)
        security_axis.grid(axis="y", color="#dbe3ed", linewidth=0.8)
        security_axis.set_axisbelow(True)
        figure.tight_layout(pad=2.2)

        canvas = FigureCanvasTkAgg(figure, master=self)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

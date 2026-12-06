"""Главное окно настольного симулятора ARP."""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from core.attacker import Attacker
from core.defender import Defender, DefenderMode
from core.events import SimulationEventType
from core.metrics import MetricsSnapshot, SimulationMetrics
from core.network import NetworkSimulator, create_demo_network
from core.traffic import TrafficGenerator
from ui.charts_window import ChartsWindow
from ui.log_view import LogView
from ui.metrics_view import MetricsView
from ui.tables_view import TablesView
from ui.topology_view import TopologyView
from utils.report import export_csv, export_json


class MainWindow:
    """Связывает существующую бизнес-модель с представлениями Tkinter."""

    COLORS = {
        "background": "#f1f5f9",
        "surface": "#ffffff",
        "text": "#172033",
        "muted": "#64748b",
        "blue": "#2563eb",
        "blue_dark": "#1d4ed8",
        "red": "#dc2626",
        "green": "#16a34a",
        "border": "#dbe3ed",
    }
    EVENT_LABELS = {
        SimulationEventType.ATTACK_STARTED: "Атака начата",
        SimulationEventType.SPOOF_ATTEMPT: "Попытка подмены",
        SimulationEventType.SPOOF_SUCCEEDED: "Подмена выполнена",
        SimulationEventType.ATTACK_BLOCKED: "Попытка заблокирована",
        SimulationEventType.ATTACK_DETECTED: "Обнаружена аномалия",
        SimulationEventType.ATTACK_FINISHED: "Атака завершена",
    }
    MODE_LABELS = {
        DefenderMode.OFF: "Без защиты",
        DefenderMode.STATIC: "Статические ARP-записи",
        DefenderMode.MONITORING: "ARP-мониторинг",
        DefenderMode.COMBINED: "Комбинированная защита",
    }
    PACKET_BATCH_SIZE = 250

    def __init__(self, network: NetworkSimulator | None = None) -> None:
        """Создать окно и контроллеры, использующие один экземпляр сети."""
        self.root = tk.Tk()
        self.root.title("Симулятор ARP-спуфинга и методов защиты")
        self.root.geometry("1480x960")
        self.root.minsize(1120, 760)
        self.network = network or create_demo_network()
        self.attacker = Attacker()
        self.defender = Defender(self.network)
        self.traffic_generator = TrafficGenerator(self.network)
        self.metrics = SimulationMetrics(self.network)
        self.protection_mode = tk.StringVar(value=self.network.state.defender_mode)
        self.packet_count = tk.StringVar(value=str(TrafficGenerator.DEFAULT_PACKET_COUNT))
        self._seen_event_count = 0
        self._pending_packet_count = 0
        self._packet_batch_total = 0
        self._packet_batch_job: str | None = None

        self._configure_style()
        self._build_layout()
        self._refresh_views()
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _configure_style(self) -> None:
        """Настроить светлую тему, палитру и отступы компонентов."""
        self.root.configure(background=self.COLORS["background"])
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(
            ".",
            background=self.COLORS["background"],
            foreground=self.COLORS["text"],
            font=("Segoe UI", 9),
        )
        style.configure("TFrame", background=self.COLORS["background"])
        style.configure("Card.TFrame", background=self.COLORS["surface"])
        style.configure(
            "Card.TLabelframe",
            background=self.COLORS["surface"],
            bordercolor=self.COLORS["border"],
            relief="solid",
            borderwidth=1,
        )
        style.configure(
            "Card.TLabelframe.Label",
            background=self.COLORS["surface"],
            foreground=self.COLORS["text"],
            font=("Segoe UI", 10, "bold"),
        )
        style.configure(
            "TLabel",
            background=self.COLORS["background"],
            foreground=self.COLORS["text"],
        )
        style.configure(
            "Card.TLabel",
            background=self.COLORS["surface"],
            foreground=self.COLORS["text"],
        )
        style.configure(
            "Muted.Card.TLabel",
            background=self.COLORS["surface"],
            foreground=self.COLORS["muted"],
        )
        style.configure(
            "Primary.TButton",
            background=self.COLORS["blue"],
            foreground="#ffffff",
            padding=(12, 8),
            borderwidth=0,
        )
        style.map(
            "Primary.TButton",
            background=[("active", self.COLORS["blue_dark"]), ("disabled", "#94a3b8")],
        )
        style.configure("Secondary.TButton", padding=(10, 7))
        style.configure("Danger.TButton", padding=(10, 7), foreground=self.COLORS["red"])
        style.configure(
            "Treeview",
            background=self.COLORS["surface"],
            fieldbackground=self.COLORS["surface"],
            foreground=self.COLORS["text"],
            rowheight=25,
            bordercolor=self.COLORS["border"],
        )
        style.configure(
            "Treeview.Heading",
            background="#f8fafc",
            foreground=self.COLORS["muted"],
            font=("Segoe UI", 9, "bold"),
            padding=(6, 7),
        )
        style.map("Treeview", background=[("selected", "#dbeafe")])
        style.configure("TRadiobutton", background=self.COLORS["surface"])

    def _build_layout(self) -> None:
        """Расположить основные панели окна без дублирующего заголовка."""
        shell = ttk.Frame(self.root, padding=(20, 16, 20, 18))
        shell.grid(row=0, column=0, sticky="nsew")
        self.root.rowconfigure(0, weight=1)
        self.root.columnconfigure(0, weight=1)
        shell.columnconfigure(0, weight=3, uniform="main")
        shell.columnconfigure(1, weight=2, uniform="main")
        shell.rowconfigure(0, weight=3)
        shell.rowconfigure(1, weight=2)

        topology_card = ttk.LabelFrame(
            shell,
            text="  Топология сети  ",
            style="Card.TLabelframe",
            padding=12,
        )
        topology_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=(0, 10))
        self.topology_view = TopologyView(topology_card, self.network)
        self.topology_view.pack(fill=tk.BOTH, expand=True)

        right_top = ttk.Frame(shell)
        right_top.grid(row=0, column=1, sticky="nsew", pady=(0, 10))
        right_top.columnconfigure(0, weight=1)
        right_top.rowconfigure(2, weight=1)
        self._build_controls(right_top)
        self._build_protection(right_top)
        self._build_arp_tables(right_top)

        log_card = ttk.LabelFrame(
            shell,
            text="  Журнал событий  ",
            style="Card.TLabelframe",
            padding=10,
        )
        log_card.grid(row=1, column=0, sticky="nsew", padx=(0, 10), pady=(0, 0))
        self.log_view = LogView(log_card)
        self.log_view.pack(fill=tk.BOTH, expand=True)

        metrics_card = ttk.LabelFrame(
            shell,
            text="  Метрики симуляции  ",
            style="Card.TLabelframe",
            padding=12,
        )
        metrics_card.grid(row=1, column=1, sticky="nsew", pady=(0, 0))
        self.metrics_view = MetricsView(metrics_card)
        self.metrics_view.pack(fill=tk.BOTH, expand=True)

    def _build_controls(self, parent: ttk.Frame) -> None:
        """Создать панель команд симуляции и генерации пакетов."""
        card = ttk.LabelFrame(
            parent,
            text="  Управление  ",
            style="Card.TLabelframe",
            padding=10,
        )
        card.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        for column in range(3):
            card.columnconfigure(column, weight=1)
        ttk.Button(
            card,
            text="Запустить атаку",
            style="Danger.TButton",
            command=self._start_attack,
        ).grid(row=0, column=0, sticky="ew", padx=3, pady=3)
        ttk.Button(
            card,
            text="Остановить атаку",
            style="Secondary.TButton",
            command=self._stop_attack,
        ).grid(row=0, column=1, sticky="ew", padx=3, pady=3)
        ttk.Button(
            card,
            text="Сбросить сеть",
            style="Secondary.TButton",
            command=self._reset_network,
        ).grid(row=0, column=2, sticky="ew", padx=3, pady=3)
        ttk.Label(card, text="Количество пакетов", style="Muted.Card.TLabel").grid(
            row=1, column=0, sticky=tk.W, padx=3, pady=(6, 2)
        )
        ttk.Spinbox(
            card,
            from_=1,
            to=100000,
            textvariable=self.packet_count,
            width=10,
        ).grid(row=1, column=1, sticky="ew", padx=3, pady=(6, 2))
        ttk.Button(
            card,
            text="Отправить",
            style="Secondary.TButton",
            command=self._send_custom_packets,
        ).grid(row=1, column=2, sticky="ew", padx=3, pady=(6, 2))
        bottom_actions = ttk.Frame(card, style="Card.TFrame")
        bottom_actions.grid(
            row=2,
            column=0,
            columnspan=3,
            sticky="ew",
            padx=3,
            pady=(10, 2),
        )
        bottom_actions.columnconfigure(0, weight=1)
        bottom_actions.columnconfigure(1, weight=1)
        ttk.Button(
            bottom_actions,
            text="Показать графики",
            style="Secondary.TButton",
            command=self._show_charts,
        ).grid(row=0, column=0, sticky="ew", padx=(0, 3))
        ttk.Button(
            bottom_actions,
            text="Экспорт отчёта",
            style="Secondary.TButton",
            command=self._export_report,
        ).grid(row=0, column=1, sticky="ew", padx=(3, 0))

    def _build_protection(self, parent: ttk.Frame) -> None:
        """Создать переключатели реальных режимов Defender."""
        card = ttk.LabelFrame(
            parent,
            text="  Методы защиты  ",
            style="Card.TLabelframe",
            padding=(10, 7),
        )
        card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        protection_modes = (
            (DefenderMode.OFF, "Без защиты"),
            (DefenderMode.STATIC, "Статические ARP-записи"),
            (DefenderMode.MONITORING, "ARP-мониторинг"),
            (DefenderMode.COMBINED, "Комбинированная защита"),
        )
        for row, (mode, label) in enumerate(protection_modes):
            ttk.Radiobutton(
                card,
                text=label,
                value=mode.value,
                variable=self.protection_mode,
                command=self._change_protection,
            ).grid(row=row, column=0, sticky=tk.W, padx=4, pady=2)

    def _build_arp_tables(self, parent: ttk.Frame) -> None:
        """Создать карточку текущих ARP-таблиц всех узлов."""
        card = ttk.LabelFrame(
            parent,
            text="  ARP-таблицы узлов  ",
            style="Card.TLabelframe",
            padding=8,
        )
        card.grid(row=2, column=0, sticky="nsew")
        self.tables_view = TablesView(card, self.network)
        self.tables_view.pack(fill=tk.BOTH, expand=True)

    def _start_attack(self) -> None:
        """Запустить контроллер атаки и вывести события её модели."""
        try:
            result = self.attacker.start(self.network)
        except (KeyError, ValueError) as error:
            messagebox.showerror("Не удалось запустить атаку", str(error), parent=self.root)
            return
        self._refresh_views()
        if result.status.value in ("blocked", "failed"):
            self.log_view.append(result.message)

    def _stop_attack(self) -> None:
        """Остановить атаку через бизнес-логику и обновить представления."""
        result = self.attacker.stop(self.network)
        self._refresh_views()
        if result.status.value == "inactive":
            self.log_view.append(result.message)

    def _change_protection(self) -> None:
        """Включить выбранный метод через контроллер Defender."""
        mode = DefenderMode(self.protection_mode.get())
        if self.network.state.attacker_active:
            self.attacker.stop(self.network)
        try:
            if mode is DefenderMode.OFF:
                self.defender.disable()
            else:
                self.defender.enable(mode=mode)
        except (KeyError, ValueError) as error:
            messagebox.showerror("Не удалось изменить защиту", str(error), parent=self.root)
            self.protection_mode.set(self.network.state.defender_mode)
            return
        self._refresh_views()
        self.log_view.append(f"Режим защиты: {self.MODE_LABELS[mode]}.")

    def _send_custom_packets(self) -> None:
        """Проверить пользовательское количество и начать генерацию."""
        try:
            count = int(self.packet_count.get())
        except ValueError:
            messagebox.showerror(
                "Некорректное количество",
                "Введите положительное целое количество пакетов.",
                parent=self.root,
            )
            return
        if count <= 0:
            messagebox.showerror(
                "Некорректное количество",
                "Количество пакетов должно быть больше нуля.",
                parent=self.root,
            )
            return
        self._begin_packet_batch(count)

    def _begin_packet_batch(self, count: int) -> None:
        """Запустить генерацию порциями через after, не блокируя Tkinter."""
        if self._packet_batch_job is not None:
            messagebox.showinfo(
                "Генерация выполняется",
                "Дождитесь завершения текущей партии пакетов.",
                parent=self.root,
            )
            return
        self._pending_packet_count = count
        self._packet_batch_total = count
        self.network.state.is_running = True
        self._generate_packet_chunk()

    def _generate_packet_chunk(self) -> None:
        """Создать очередную ограниченную порцию виртуальных пакетов."""
        count = min(self.PACKET_BATCH_SIZE, self._pending_packet_count)
        try:
            self.traffic_generator.generate_packets(count)
        except (KeyError, ValueError) as error:
            self.network.state.is_running = False
            self._packet_batch_job = None
            messagebox.showerror("Ошибка генерации трафика", str(error), parent=self.root)
            self._refresh_views()
            return
        self._pending_packet_count -= count
        if self._pending_packet_count > 0:
            self._packet_batch_job = self.root.after(1, self._generate_packet_chunk)
        else:
            self._packet_batch_job = None
            self.network.state.is_running = False
            self._refresh_views()
            self.log_view.append(
                f"Создано виртуальных пакетов: {self._packet_batch_total}."
            )

    def _reset_network(self) -> None:
        """Остановить запланированную генерацию и сбросить единую модель."""
        if self._packet_batch_job is not None:
            self.root.after_cancel(self._packet_batch_job)
            self._packet_batch_job = None
        self._pending_packet_count = 0
        self.network.reset()
        self.protection_mode.set(DefenderMode.OFF.value)
        self._seen_event_count = 0
        self.log_view.clear()
        self.log_view.append("Сеть сброшена. Восстановлено исходное состояние модели.")
        self._refresh_views()

    def _show_charts(self) -> None:
        """Открыть окно графиков на основе актуальных измеренных метрик."""
        ChartsWindow(self.root, self.metrics.get_snapshot())

    def _export_report(self) -> None:
        """Экспортировать актуальные метрики, таблицы, пакеты и события."""
        destination_name = filedialog.asksaveasfilename(
            parent=self.root,
            title="Экспорт отчёта",
            defaultextension=".json",
            filetypes=(("Отчёт JSON", "*.json"), ("Таблица CSV", "*.csv")),
        )
        if not destination_name:
            return
        destination = Path(destination_name)
        snapshot = self.metrics.get_snapshot()
        report = self._build_report(snapshot)
        try:
            if destination.suffix.lower() == ".csv":
                rows = [
                    {"Раздел": "Метрика", "Название": key, "Значение": str(value)}
                    for key, value in report["metrics"].items()
                ]
                export_csv(rows, destination)
            else:
                export_json(report, destination)
        except OSError as error:
            messagebox.showerror("Ошибка экспорта", str(error), parent=self.root)
            return
        messagebox.showinfo(
            "Отчёт сохранён",
            f"Результаты сохранены в файл:\n{destination}",
            parent=self.root,
        )

    def _build_report(self, snapshot: MetricsSnapshot) -> dict[str, Any]:
        """Подготовить сериализуемый снимок текущей модели без её копирования."""
        return {
            "protection_mode": self.network.state.defender_mode,
            "metrics": {
                "packets_sent": snapshot.packets_sent,
                "packets_intercepted": snapshot.packets_intercepted,
                "interception_percentage": snapshot.interception_percentage,
                "arp_spoof_attempts": snapshot.arp_spoof_attempts,
                "detected_anomalies": snapshot.detected_anomalies,
                "blocked_attempts": snapshot.blocked_attempts,
                "detection_time": snapshot.detection_time_display,
                "attack_status": snapshot.attack_status,
            },
            "nodes": [
                {
                    "name": node.name,
                    "ip_address": node.ip_address,
                    "mac_address": node.mac_address,
                    "arp_entries": [
                        {
                            "ip_address": entry.ip_address,
                            "mac_address": entry.mac_address,
                            "is_static": entry.is_static,
                        }
                        for entry in self.network.state.get_arp_table(
                            node.ip_address
                        ).get_entries()
                    ],
                }
                for node in self.network.get_nodes()
            ],
            "packets": [
                {
                    "id": packet.packet_id,
                    "simulation_time": packet.simulation_time,
                    "source_ip": packet.source_ip,
                    "destination_ip": packet.destination_ip,
                    "route": list(packet.route),
                }
                for packet in self.network.state.packets
            ],
            "events": [
                {
                    "type": event.event_type.value,
                    "message": event.message,
                    "occurred_at": event.occurred_at.isoformat(),
                }
                for event in self.network.state.events
            ],
        }

    def _refresh_views(self) -> None:
        """Синхронизировать маршруты, ARP, события и метрики из модели."""
        self.topology_view.refresh()
        self.tables_view.refresh()
        self.metrics_view.update_metrics(self.metrics.get_snapshot())
        self._append_model_events()

    def _append_model_events(self) -> None:
        """Вывести только новые события, сохранённые бизнес-логикой."""
        events = self.network.state.events
        if self._seen_event_count > len(events):
            self._seen_event_count = 0
        for event in events[self._seen_event_count :]:
            label = self.EVENT_LABELS.get(event.event_type, event.event_type.value)
            timestamp = event.occurred_at.astimezone().strftime("%H:%M:%S")
            self.log_view.append(f"{timestamp}  {label} · {event.message}")
        self._seen_event_count = len(events)

    def _close(self) -> None:
        """Отменить таймеры и закрыть приложение без фоновых задач."""
        if self._packet_batch_job is not None:
            self.root.after_cancel(self._packet_batch_job)
        self.root.destroy()

    def run(self) -> None:
        """Запустить главный цикл событий Tkinter."""
        self.root.mainloop()

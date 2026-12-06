"""Табличное представление актуальных ARP-записей модели."""

import tkinter as tk
from tkinter import ttk

from core.network import NetworkSimulator


class TablesView(ttk.Frame):
    """Показывает записи каждого узла напрямую из состояния симуляции."""

    def __init__(self, parent: tk.Misc, network: NetworkSimulator) -> None:
        """Создать Treeview для владельца, IP, MAC и типа ARP-записи."""
        super().__init__(parent)
        self.network = network
        self.tree = ttk.Treeview(
            self,
            columns=("owner", "ip", "mac", "type"),
            show="headings",
            height=7,
        )
        for key, title in (
            ("owner", "Узел"),
            ("ip", "IP-адрес"),
            ("mac", "MAC-адрес"),
            ("type", "Тип"),
        ):
            self.tree.heading(key, text=title)
        self.tree.column("owner", width=90, minwidth=75, anchor=tk.W)
        self.tree.column("ip", width=112, minwidth=100, anchor=tk.W)
        self.tree.column("mac", width=145, minwidth=120, anchor=tk.W)
        self.tree.column("type", width=80, minwidth=70, anchor=tk.CENTER)
        scrollbar = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.refresh()

    def refresh(self) -> None:
        """Перечитать ARP-таблицы из модели без локального дублирования данных."""
        self.tree.delete(*self.tree.get_children())
        for node in self.network.get_nodes():
            table = self.network.state.arp_tables.get(node.ip_address)
            entries = table.get_entries() if table is not None else ()
            if not entries:
                self.tree.insert(
                    "",
                    tk.END,
                    values=(node.name, "—", "Нет записей", "—"),
                )
                continue
            for entry in entries:
                self.tree.insert(
                    "",
                    tk.END,
                    values=(
                        node.name,
                        entry.ip_address,
                        entry.mac_address,
                        "Статическая" if entry.is_static else "Динамическая",
                    ),
                )

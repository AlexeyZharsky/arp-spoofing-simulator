"""Представление журнала событий."""

import tkinter as tk
from tkinter import ttk


class LogView(ttk.Frame):
    """Показывает события модели в прокручиваемом текстовом журнале."""

    def __init__(self, parent: tk.Misc) -> None:
        """Создать только для чтения поле журнала."""
        super().__init__(parent)
        self.text = tk.Text(self, height=8, wrap=tk.WORD, state=tk.DISABLED)
        scrollbar = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self.text.yview)
        self.text.configure(yscrollcommand=scrollbar.set)
        self.text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.append("Приложение готово. События симуляции пока не генерируются.")

    def append(self, message: str) -> None:
        """Добавить сообщение в конец журнала."""
        self.text.configure(state=tk.NORMAL)
        self.text.insert(tk.END, f"{message}\n")
        self.text.configure(state=tk.DISABLED)

    def clear(self) -> None:
        """Очистить содержимое журнала перед отображением нового эксперимента."""
        self.text.configure(state=tk.NORMAL)
        self.text.delete("1.0", tk.END)
        self.text.configure(state=tk.DISABLED)

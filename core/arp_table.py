"""Изолированная модель ARP-таблицы виртуального узла."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ArpEntry:
    """Сопоставление IP- и MAC-адреса внутри симуляции."""

    ip_address: str
    mac_address: str
    is_static: bool = False


@dataclass
class ArpTable:
    """Хранит динамические и статические записи без доступа к ОС."""

    entries: dict[str, ArpEntry] = field(default_factory=dict)
    _initial_entries: tuple[ArpEntry, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        """Скопировать начальные записи и сохранить исходный снимок."""
        self.entries = {
            ip_address: self._copy_entry(entry)
            for ip_address, entry in self.entries.items()
        }
        self._initial_entries = self.get_entries()

    def add_entry(self, entry: ArpEntry) -> bool:
        """Безопасно добавить запись, не перезаписывая другую статическую."""
        if entry.is_static:
            return self.add_static_entry(entry)
        return self.update_dynamic(entry.ip_address, entry.mac_address)

    def update_dynamic(self, ip_address: str, mac_address: str) -> bool:
        """Обновить динамическую запись; статические записи остаются неизменны."""
        current_entry = self.entries.get(ip_address)
        if current_entry is not None and current_entry.is_static:
            return False
        self.entries[ip_address] = ArpEntry(ip_address, mac_address)
        return True

    def add_static_entry(self, entry: ArpEntry) -> bool:
        """Добавить статическую запись или повысить динамическую до статической."""
        current_entry = self.entries.get(entry.ip_address)
        if current_entry is not None and current_entry.is_static:
            return current_entry.mac_address == entry.mac_address
        self.entries[entry.ip_address] = ArpEntry(
            entry.ip_address,
            entry.mac_address,
            is_static=True,
        )
        return True

    def make_dynamic(self, ip_address: str) -> bool:
        """Явно снять статический флаг; вернуть False, если записи нет."""
        current_entry = self.entries.get(ip_address)
        if current_entry is None:
            return False
        if current_entry.is_static:
            self.entries[ip_address] = ArpEntry(ip_address, current_entry.mac_address)
        return True

    def get_entry(self, ip_address: str) -> ArpEntry | None:
        """Вернуть независимую копию записи по IP-адресу."""
        entry = self.entries.get(ip_address)
        return self._copy_entry(entry) if entry is not None else None

    def get_entries(self) -> tuple[ArpEntry, ...]:
        """Вернуть копии всех записей для безопасного отображения."""
        return tuple(self._copy_entry(entry) for entry in self.entries.values())

    def clear(self) -> None:
        """Удалить все текущие записи, сохранив исходный снимок для сброса."""
        self.entries.clear()

    def restore(self, entries: tuple[ArpEntry, ...]) -> None:
        """Заменить текущее содержимое копиями переданных записей."""
        self.entries.clear()
        self.entries.update(
            (entry.ip_address, self._copy_entry(entry))
            for entry in entries
        )

    def restore_entry(self, entry: ArpEntry) -> None:
        """Восстановить конкретную запись без изменения остальных."""
        self.entries[entry.ip_address] = self._copy_entry(entry)

    def reset(self) -> None:
        """Восстановить начальное содержимое таблицы."""
        self.restore(self._initial_entries)

    @staticmethod
    def _copy_entry(entry: ArpEntry) -> ArpEntry:
        """Создать независимый объект неизменяемой ARP-записи."""
        return ArpEntry(entry.ip_address, entry.mac_address, entry.is_static)

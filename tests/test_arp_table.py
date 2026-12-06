"""Тесты изолированной ARP-таблицы."""

import unittest

from core.arp_table import ArpEntry, ArpTable


class ArpTableTests(unittest.TestCase):
    """Проверки динамических и статических записей."""

    def test_dynamic_entry_can_be_updated(self) -> None:
        """Динамическое соответствие IP → MAC заменяется новым."""
        table = ArpTable()
        self.assertTrue(table.update_dynamic("192.168.1.1", "AA:AA:AA:AA:AA"))
        self.assertTrue(table.update_dynamic("192.168.1.1", "BB:BB:BB:BB:BB"))
        self.assertEqual(
            table.get_entry("192.168.1.1"),
            ArpEntry("192.168.1.1", "BB:BB:BB:BB:BB"),
        )

    def test_static_entry_cannot_be_changed_by_dynamic_update(self) -> None:
        """Попытка изменить статическую запись оставляет исходное значение."""
        original = ArpEntry("192.168.1.1", "AA:AA:AA:AA:AA", is_static=True)
        table = ArpTable({original.ip_address: original})

        self.assertFalse(table.update_dynamic(original.ip_address, "BB:BB:BB:BB:BB"))
        self.assertFalse(table.add_entry(ArpEntry(original.ip_address, "CC:CC:CC:CC:CC")))
        self.assertFalse(
            table.add_static_entry(
                ArpEntry(original.ip_address, "DD:DD:DD:DD:DD", is_static=True)
            )
        )
        self.assertEqual(table.get_entry(original.ip_address), original)

    def test_display_entries_are_copies_and_clear_can_be_reset(self) -> None:
        """Снимок не зависит от таблицы, а reset восстанавливает исходные записи."""
        original = ArpEntry("192.168.1.1", "AA:AA:AA:AA:AA")
        table = ArpTable({original.ip_address: original})
        displayed_entries = table.get_entries()
        table.clear()

        self.assertEqual(displayed_entries, (original,))
        self.assertEqual(table.get_entries(), ())
        table.reset()
        self.assertEqual(table.get_entries(), (original,))
        self.assertIsNot(table.get_entry(original.ip_address), original)


if __name__ == "__main__":
    unittest.main()

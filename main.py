"""Точка входа демонстрационного симулятора ARP."""

from ui.main_window import MainWindow


def main() -> None:
    """Создать главное окно и запустить цикл обработки событий Tkinter."""
    application = MainWindow()
    application.run()


if __name__ == "__main__":
    main()

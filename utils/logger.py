"""Настройка стандартного логирования приложения."""

import logging


def get_logger(name: str = "arp_simulator") -> logging.Logger:
    """Получить именованный логгер без глобальной настройки обработчиков."""
    return logging.getLogger(name)

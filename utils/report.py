"""Экспорт результатов симуляции в JSON и CSV."""

import csv
import json
from pathlib import Path
from typing import Any


def export_json(data: dict[str, Any], destination: Path) -> None:
    """Сохранить отчёт в JSON с русскоязычными данными и отступами."""
    with destination.open("w", encoding="utf-8") as report_file:
        json.dump(data, report_file, ensure_ascii=False, indent=2)
        report_file.write("\n")


def export_csv(rows: list[dict[str, str]], destination: Path) -> None:
    """Сохранить плоские строки отчёта в UTF-8 CSV."""
    fieldnames = list(rows[0]) if rows else ["Раздел", "Название", "Значение"]
    with destination.open("w", encoding="utf-8-sig", newline="") as report_file:
        writer = csv.DictWriter(report_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

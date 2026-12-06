"""Динамическая визуализация виртуальной топологии сети."""

import tkinter as tk
from tkinter import ttk

from core.network import NetworkSimulator, NetworkNode


class TopologyView(ttk.Frame):
    """Показывает узлы, физические сегменты и актуальный маршрут трафика."""

    COLORS = {
        "background": "#ffffff",
        "line": "#cbd5e1",
        "route": "#2563eb",
        "attack": "#dc2626",
        "protected": "#16a34a",
        "node_fill": "#f8fafc",
        "node_border": "#94a3b8",
        "text": "#172033",
        "muted": "#64748b",
    }
    ATTACKER_IP = "192.168.1.5"
    CLIENT_IP = "192.168.1.10"
    SERVER_IP = "8.8.8.8"

    def __init__(self, parent: tk.Misc, network: NetworkSimulator) -> None:
        """Создать Canvas и привязать его к единому состоянию сети."""
        super().__init__(parent)
        self.network = network
        self.canvas = tk.Canvas(
            self,
            background=self.COLORS["background"],
            highlightthickness=0,
            height=270,
        )
        self.canvas.pack(fill=tk.BOTH, expand=True)
        self.canvas.bind("<Configure>", self._draw)
        self.refresh()

    def refresh(self) -> None:
        """Перерисовать сеть на основании актуальной модели и состояния атаки."""
        self._draw()

    def _draw(self, _event: tk.Event | None = None) -> None:
        """Перерисовать узлы и вычисляемый маршрут при изменении размера."""
        self.canvas.delete("all")
        width = max(self.canvas.winfo_width(), 600)
        height = max(self.canvas.winfo_height(), 250)
        positions = self._get_positions(width, height)
        nodes = {node.ip_address: node for node in self.network.get_nodes()}
        if not nodes:
            self.canvas.create_text(
                width / 2,
                height / 2,
                text="В топологии нет узлов",
                fill=self.COLORS["muted"],
            )
            return

        client_ip = self._find_ip(nodes, "Клиент", self.CLIENT_IP)
        gateway_ip = self._find_ip(nodes, "Шлюз", "192.168.1.1")
        attacker_ip = self._find_ip(nodes, "Атакующий", self.ATTACKER_IP)
        server_ip = self._find_ip(nodes, "Сервер", self.SERVER_IP)
        self._draw_link(positions, client_ip, gateway_ip)
        self._draw_link(positions, gateway_ip, server_ip)
        self._draw_link(positions, gateway_ip, attacker_ip)

        route = self._calculate_current_route(client_ip, server_ip)
        attacked_route = attacker_ip in route
        route_color = self.COLORS["attack"] if attacked_route else self.COLORS["route"]
        self._draw_route(positions, route, route_color)

        for ip_address, node in nodes.items():
            self._draw_node(
                positions.get(ip_address, (width / 2, height / 2)),
                node,
                ip_address == attacker_ip and attacked_route,
                ip_address == gateway_ip and self.network.state.defender_enabled,
            )

    @staticmethod
    def _find_ip(nodes: dict[str, NetworkNode], name: str, fallback: str) -> str:
        """Найти адрес по названию узла или использовать адрес демосети."""
        return next(
            (ip_address for ip_address, node in nodes.items() if node.name == name),
            fallback,
        )

    @staticmethod
    def _get_positions(width: int, height: int) -> dict[str, tuple[float, float]]:
        """Рассчитать расположение стандартных четырёх узлов относительно Canvas."""
        return {
            "192.168.1.10": (width * 0.17, height * 0.43),
            "192.168.1.1": (width * 0.50, height * 0.43),
            "192.168.1.5": (width * 0.50, height * 0.77),
            "8.8.8.8": (width * 0.83, height * 0.43),
        }

    def _calculate_current_route(self, source_ip: str, destination_ip: str) -> tuple[str, ...]:
        """Построить путь по следующим узлам, вычисленным моделью сети."""
        route = [source_ip]
        visited = {source_ip}
        current_ip = source_ip
        while current_ip != destination_ip and len(route) <= len(self.network.get_nodes()):
            if self.network.topology.is_layer2_reachable(current_ip, destination_ip):
                next_ip = destination_ip
            else:
                next_ip = self.network.get_next_hop(current_ip, destination_ip)
            if next_ip is None or next_ip in visited:
                break
            route.append(next_ip)
            visited.add(next_ip)
            current_ip = next_ip
        return tuple(route)

    def _draw_link(
        self,
        positions: dict[str, tuple[float, float]],
        first_ip: str,
        second_ip: str,
    ) -> None:
        """Отрисовать физическую связь, если оба узла присутствуют."""
        if first_ip not in positions or second_ip not in positions:
            return
        x1, y1 = positions[first_ip]
        x2, y2 = positions[second_ip]
        self.canvas.create_line(
            x1,
            y1,
            x2,
            y2,
            fill=self.COLORS["line"],
            width=2,
            dash=(4, 4),
            tags=("base-link",),
        )

    def _draw_route(
        self,
        positions: dict[str, tuple[float, float]],
        route: tuple[str, ...],
        color: str,
    ) -> None:
        """Наложить цветной маршрут, рассчитанный по текущей сетевой модели."""
        for first_ip, second_ip in zip(route, route[1:]):
            if first_ip not in positions or second_ip not in positions:
                continue
            x1, y1 = positions[first_ip]
            x2, y2 = positions[second_ip]
            self.canvas.create_line(
                x1,
                y1,
                x2,
                y2,
                fill=color,
                width=4,
                arrow=tk.LAST,
                arrowshape=(10, 12, 4),
                tags=("active-route",),
            )

    def _draw_node(
        self,
        position: tuple[float, float],
        node: NetworkNode,
        is_attacker_route: bool,
        is_protected: bool,
    ) -> None:
        """Отрисовать карточку узла с адресами и индикатором роли."""
        x, y = position
        half_width, half_height = 98, 45
        outline = (
            self.COLORS["attack"]
            if is_attacker_route
            else self.COLORS["protected"]
            if is_protected
            else self.COLORS["node_border"]
        )
        fill = "#fef2f2" if is_attacker_route else self.COLORS["node_fill"]
        self.canvas.create_rectangle(
            x - half_width,
            y - half_height,
            x + half_width,
            y + half_height,
            fill=fill,
            outline=outline,
            width=2 if is_attacker_route or is_protected else 1,
        )
        self.canvas.create_text(
            x,
            y - 26,
            text=node.name,
            fill=self.COLORS["text"],
            font=("TkDefaultFont", 10, "bold"),
        )
        self.canvas.create_text(
            x,
            y - 7,
            text=f"IP  {node.ip_address}",
            fill=self.COLORS["muted"],
            font=("TkDefaultFont", 8),
        )
        self.canvas.create_text(
            x,
            y + 11,
            text=f"MAC  {node.mac_address}",
            fill=self.COLORS["muted"],
            font=("TkDefaultFont", 8),
        )

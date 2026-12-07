"""Zero-dependency Prometheus metrics collector for Schreiner Payment System."""

from __future__ import annotations

import threading
from collections import defaultdict


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    pairs = ",".join(f'{k}="{_escape_label(v)}"' for k, v in labels)
    return "{" + pairs + "}"


class MetricsRegistry:
    """Thread-safe Prometheus text exposition metrics registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], float]] = (
            defaultdict(lambda: defaultdict(float))
        )
        self._gauges: dict[str, dict[tuple[tuple[str, str], ...], float]] = (
            defaultdict(lambda: defaultdict(float))
        )
        self._help: dict[str, tuple[str, str]] = {
            "schreiner_pay_checkouts_created_total": (
                "counter",
                "Total number of watch-only crypto checkouts created.",
            ),
            "schreiner_pay_checkouts_confirmed_total": (
                "counter",
                "Total number of checkouts confirmed on-chain.",
            ),
            "schreiner_pay_checkouts_expired_total": (
                "counter",
                "Total number of checkouts expired without settlement.",
            ),
            "schreiner_pay_tx_replay_blocked_total": (
                "counter",
                "Total duplicate tx_hash replay attempts blocked with HTTP 409.",
            ),
            "schreiner_pay_counterfeit_token_rejected_total": (
                "counter",
                "Total transfers rejected due to unofficial or counterfeit token contract.",
            ),
            "schreiner_pay_watcher_scans_total": (
                "counter",
                "Total background chain watcher scan iterations completed.",
            ),
            "schreiner_pay_webhook_deliveries_total": (
                "counter",
                "Total signed webhook delivery outcomes by final status.",
            ),
            "schreiner_pay_active_checkouts": (
                "gauge",
                "Current number of pending or confirming checkouts.",
            ),
            "schreiner_pay_sse_connections": (
                "gauge",
                "Current number of open Server-Sent Events streams.",
            ),
        }

    def inc(self, name: str, amount: float = 1.0, **labels: str) -> None:
        key = tuple(sorted((k, str(v)) for k, v in labels.items()))
        with self._lock:
            self._counters[name][key] += amount

    def set_gauge(self, name: str, value: float, **labels: str) -> None:
        key = tuple(sorted((k, str(v)) for k, v in labels.items()))
        with self._lock:
            self._gauges[name][key] = value

    def inc_gauge(self, name: str, delta: float = 1.0, **labels: str) -> None:
        key = tuple(sorted((k, str(v)) for k, v in labels.items()))
        with self._lock:
            self._gauges[name][key] = self._gauges[name].get(key, 0.0) + delta

    def render_prometheus(self) -> str:
        """Render all registered counters and gauges in Prometheus 0.0.4 format."""
        lines: list[str] = []
        with self._lock:
            for name, (mtype, help_text) in self._help.items():
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} {mtype}")
                store = self._counters[name] if mtype == "counter" else self._gauges[name]
                if not store:
                    if mtype == "gauge" or name == "schreiner_pay_tx_replay_blocked_total":
                        lines.append(f"{name} 0")
                else:
                    for lbls, val in sorted(store.items()):
                        formatted = int(val) if val == int(val) else val
                        lines.append(f"{name}{_format_labels(lbls)} {formatted}")
        return "\n".join(lines) + "\n"

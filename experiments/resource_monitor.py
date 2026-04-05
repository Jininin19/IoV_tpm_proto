from __future__ import annotations

import csv
import threading
import time
from pathlib import Path
from typing import Any



class ResourceMonitor:
    def __init__(self, output_path: str | Path, sample_interval_sec: float = 1.0):
        self.output_path = Path(output_path)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self.sample_interval_sec = sample_interval_sec
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._fieldnames = [
            "timestamp",
            "node_id",
            "node_type",
            "cpu_percent",
            "mem_mb",
            "net_rx_kbps",
            "net_tx_kbps",
        ]

    def _sample_targets(self) -> list[dict[str, Any]]:
        try:
            import psutil
        except ModuleNotFoundError:
            return []
        samples: list[dict[str, Any]] = []
        for proc in psutil.process_iter(["pid", "name", "cmdline", "memory_info"]):
            try:
                cmdline = " ".join(proc.info.get("cmdline") or [])
                name = proc.info.get("name") or f"pid-{proc.pid}"
                if not any(
                    token in cmdline
                    for token in ("issuer_server.py", "rsu_server.py", "ta_server.py", "attack_runner.py", "bench_runner.py")
                ):
                    continue
                cpu = proc.cpu_percent(interval=None)
                mem_mb = round((proc.info["memory_info"].rss or 0) / (1024 * 1024), 3)
                samples.append(
                    {
                        "timestamp": time.time(),
                        "node_id": name,
                        "node_type": "service" if "server.py" in cmdline else "runner",
                        "cpu_percent": round(cpu, 3),
                        "mem_mb": mem_mb,
                        "net_rx_kbps": 0.0,
                        "net_tx_kbps": 0.0,
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return samples

    def _run(self) -> None:
        with self.output_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=self._fieldnames)
            writer.writeheader()
            while not self._stop.is_set():
                for sample in self._sample_targets():
                    writer.writerow(sample)
                handle.flush()
                self._stop.wait(self.sample_interval_sec)

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="resource-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.sample_interval_sec * 2)


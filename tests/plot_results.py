"""Generate high-resolution matplotlib charts from MySQL Laragon or exported CSV."""

from __future__ import annotations

import argparse
import csv
import os
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pymysql
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = ROOT_DIR / "dashboard" / ".env"
CHARTS_DIR = ROOT_DIR / "docs" / "charts"
SCENARIOS = ["S1", "S2", "S3", "S4"]
SCENARIO_LABELS = [
    "S1\nPlaintext\n(1883)",
    "S2\nHMAC-SHA256\n(1883)",
    "S3\nTLS 1.2/1.3\n(8883)",
    "S4\nTLS + HMAC\n(8883)",
]
COLORS = ["#64748b", "#f59e0b", "#3b82f6", "#8b5cf6"]


def fetch_rows_from_db() -> list[dict]:
    load_dotenv(ENV_PATH)
    conn = pymysql.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "rfid_security_db"),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=5,
    )
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT scenario, payload_bytes, hmac_us, mem_used_bytes
                FROM access_logs
                WHERE device_id = 'esp32s3-01'
                ORDER BY id ASC
                """
            )
            return cur.fetchall()
    finally:
        conn.close()


def fetch_rows_from_csv(csv_path: Path) -> list[dict]:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _bar_chart(
    values: list[float],
    stds: list[float],
    title: str,
    ylabel: str,
    out_path: Path,
    unit: str,
) -> None:
    fig, ax = plt.subplots(figsize=(8.5, 5.2), dpi=300)
    bars = ax.bar(SCENARIO_LABELS, values, yerr=stds, capsize=5, color=COLORS, edgecolor="#0f172a", linewidth=0.8)
    ax.set_title(title, fontsize=13, fontweight="bold", pad=14)
    ax.set_ylabel(ylabel, fontsize=11)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)

    max_val = max((v + s for v, s in zip(values, stds)), default=1.0)
    ax.set_ylim(0, max_val * 1.22 if max_val > 0 else 10)

    for bar, val in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + (max_val * 0.03 if max_val > 0 else 0.3),
            f"{val:.2f} {unit}",
            ha="center",
            va="bottom",
            fontsize=9.5,
            fontweight="bold",
        )

    fig.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(description="Plot ESP32-S3 RFID security comparison charts.")
    parser.add_argument("--csv", type=Path, default=None, help="Optional path to exported rfid_access_logs.csv")
    args = parser.parse_args()

    try:
        rows = fetch_rows_from_csv(args.csv) if args.csv else fetch_rows_from_db()
    except Exception as exc:
        print(f"[ERROR] Gagal membaca data: {exc}")
        return 1

    if not rows:
        print("[WARNING] Belum ada data di access_logs / CSV. Jalankan pengujian skenario S1-S4 terlebih dahulu.")
        return 1

    grouped: dict[str, dict[str, list[float]]] = {
        sc: defaultdict(list) for sc in SCENARIOS
    }
    for r in rows:
        sc = str(r.get("scenario", "")).upper()
        if sc not in grouped:
            continue
        grouped[sc]["payload_bytes"].append(float(r.get("payload_bytes", 0) or 0))
        grouped[sc]["hmac_us"].append(float(r.get("hmac_us", 0) or 0))
        grouped[sc]["mem_used_bytes"].append(float(r.get("mem_used_bytes", 0) or 0))

    def _stats(metric: str) -> tuple[list[float], list[float]]:
        means: list[float] = []
        stds: list[float] = []
        for sc in SCENARIOS:
            vals = grouped[sc][metric]
            if vals:
                means.append(statistics.mean(vals))
                stds.append(statistics.stdev(vals) if len(vals) > 1 else 0.0)
            else:
                means.append(0.0)
                stds.append(0.0)
        return means, stds

    p_mean, p_std = _stats("payload_bytes")
    h_mean, h_std = _stats("hmac_us")
    m_mean, m_std = _stats("mem_used_bytes")

    _bar_chart(
        p_mean,
        p_std,
        "Perbandingan Ukuran Payload MQTT per Skenario (S1–S4)",
        "Ukuran Payload Rata-rata (Byte)",
        CHARTS_DIR / "payload_comparison.png",
        "B",
    )
    _bar_chart(
        h_mean,
        h_std,
        "Perbandingan Waktu Komputasi HMAC-SHA256 pada ESP32-S3",
        "Waktu Proses (µs)",
        CHARTS_DIR / "hmac_time_comparison.png",
        "µs",
    )
    _bar_chart(
        m_mean,
        m_std,
        "Perbandingan Penggunaan Memori Heap ESP32-S3 per Skenario",
        "Heap RAM Digunakan (Byte)",
        CHARTS_DIR / "memory_comparison.png",
        "B",
    )

    print(f"[OK] 3 grafik berhasil disimpan di: {CHARTS_DIR}")
    for sc in SCENARIOS:
        n = len(grouped[sc]["payload_bytes"])
        print(
            f"  {sc}: n={n}, avg_payload={p_mean[SCENARIOS.index(sc)]:.2f} B, "
            f"avg_hmac={h_mean[SCENARIOS.index(sc)]:.2f} us, "
            f"avg_ram={m_mean[SCENARIOS.index(sc)]:.2f} B"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

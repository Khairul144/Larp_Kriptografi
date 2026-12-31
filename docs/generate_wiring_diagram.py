"""Generate a clean, 100% pin-accurate hardware wiring diagram PNG for ESP32-S3 + RC522 + OLED SSD1306."""

from __future__ import annotations

import shutil
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt


def _draw_orthogonal_wire(
    ax: plt.Axes,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    x_mid: float,
    color: str,
    label: str | None = None,
    label_pos: tuple[float, float] | None = None,
) -> None:
    xs = [x1, x_mid, x_mid, x2]
    ys = [y1, y1, y2, y2]
    # White halo for visual clarity at crossings
    ax.plot(xs, ys, color="#f8fafc", linewidth=5.2, solid_capstyle="round", solid_joinstyle="round", zorder=2)
    ax.plot(xs, ys, color=color, linewidth=2.6, solid_capstyle="round", solid_joinstyle="round", zorder=3)
    ax.scatter([x1, x2], [y1, y2], color=color, s=42, zorder=5, edgecolors="#0f172a", linewidths=0.7)
    if label and label_pos:
        ax.text(
            label_pos[0],
            label_pos[1],
            label,
            fontsize=7.8,
            fontweight="bold",
            color=color,
            ha="center",
            va="center",
            bbox=dict(boxstyle="round,pad=0.18", facecolor="#ffffff", edgecolor=color, linewidth=0.8),
            zorder=6,
        )


def build_diagram(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(15.5, 9.6), dpi=300)
    fig.patch.set_facecolor("#f8fafc")
    ax.set_facecolor("#f8fafc")
    ax.set_xlim(0, 16.0)
    ax.set_ylim(0, 10.2)
    ax.axis("off")

    # Header
    ax.text(
        8.0,
        9.72,
        "Skema Rangkaian Perangkat Keras: ESP32-S3-DevKitC-1 + RC522 + OLED + Passive Buzzer",
        fontsize=14.0,
        fontweight="bold",
        color="#0f172a",
        ha="center",
        va="center",
    )
    ax.text(
        8.0,
        9.32,
        "Indikator Akses & Skenario (S1–S4) Menggunakan LED RGB Bawaan ESP32-S3 (GPIO 48) — Tanpa LED Eksternal",
        fontsize=10.2,
        color="#475569",
        ha="center",
        va="center",
    )

    # =========================================================================
    # 1. MODULE: OLED SSD1306 (Top Left)
    # =========================================================================
    oled_box = patches.FancyBboxPatch(
        (0.45, 5.75),
        3.65,
        2.65,
        boxstyle="round,pad=0.12",
        facecolor="#0f3d7a",
        edgecolor="#0f172a",
        linewidth=1.8,
        zorder=1,
    )
    ax.add_patch(oled_box)
    # OLED glass screen preview
    ax.add_patch(
        patches.Rectangle((0.68, 6.25), 1.95, 1.45, facecolor="#0b1120", edgecolor="#38bdf8", linewidth=1.2, zorder=2)
    )
    ax.add_patch(patches.Rectangle((0.72, 7.36), 1.87, 0.30, facecolor="#facc15", alpha=0.85, zorder=3))
    ax.text(1.65, 7.51, "S4: TLS+HMAC", fontsize=7.2, fontweight="bold", color="#0f172a", ha="center", va="center", zorder=4)
    ax.text(1.65, 6.85, "UID: A1B2C3D4\nALLOW [OK]", fontsize=7.4, color="#38bdf8", ha="center", va="center", family="monospace", zorder=4)
    ax.text(2.28, 8.12, "OLED SSD1306 0.96\" (I2C)", fontsize=9.5, fontweight="bold", color="#ffffff", ha="center", va="center", zorder=4)
    ax.text(2.28, 5.95, "Ikuti tulisan putih (silkscreen) di PCB", fontsize=7.1, color="#fde68a", ha="center", va="center", zorder=4)

    oled_pins = {
        "VCC": 7.80,
        "GND": 7.25,
        "SDA": 6.70,
        "SCL": 6.15,
    }
    for name, py in oled_pins.items():
        ax.text(3.92, py, name, fontsize=8.3, fontweight="bold", color="#ffffff", ha="right", va="center", zorder=4)

    # =========================================================================
    # 2. MODULE: RFID-RC522 (Bottom Left)
    # =========================================================================
    rc_box = patches.FancyBboxPatch(
        (0.45, 1.45),
        3.65,
        3.95,
        boxstyle="round,pad=0.12",
        facecolor="#1d4ed8",
        edgecolor="#0f172a",
        linewidth=1.8,
        zorder=1,
    )
    ax.add_patch(rc_box)
    ax.text(2.28, 5.15, "RFID-RC522 (SPI 3.3V)", fontsize=9.5, fontweight="bold", color="#ffffff", ha="center", va="center", zorder=4)
    # Decorative RFID waves
    for r in (0.28, 0.48, 0.68):
        ax.add_patch(patches.Circle((1.42, 3.15), r, fill=False, edgecolor="#93c5fd", linewidth=1.2, linestyle="-", zorder=2))
    ax.text(1.42, 2.05, "13.56 MHz\nMIFARE", fontsize=7.5, color="#dbeafe", ha="center", va="center", fontweight="bold", zorder=3)

    rc_pins = [
        ("1: VCC (3.3V)", 4.78),
        ("2: RST", 4.33),
        ("3: GND", 3.88),
        ("4: IRQ", 3.43),
        ("5: MISO", 2.98),
        ("6: MOSI", 2.53),
        ("7: SCK", 2.08),
        ("8: SS/SDA", 1.63),
    ]
    for label, py in rc_pins:
        txt_col = "#cbd5e1" if "IRQ" in label else "#ffffff"
        ax.text(3.92, py, label, fontsize=8.0, fontweight="bold", color=txt_col, ha="right", va="center", zorder=4)

    # =========================================================================
    # 3. MODULE: ESP32-S3-DevKitC-1 (Right)
    # =========================================================================
    esp_box = patches.FancyBboxPatch(
        (10.65, 1.45),
        4.75,
        6.95,
        boxstyle="round,pad=0.14",
        facecolor="#1e293b",
        edgecolor="#0f172a",
        linewidth=2.0,
        zorder=1,
    )
    ax.add_patch(esp_box)
    # WROOM metal shield
    ax.add_patch(
        patches.FancyBboxPatch(
            (12.25, 6.25),
            2.15,
            1.75,
            boxstyle="round,pad=0.06",
            facecolor="#94a3b8",
            edgecolor="#cbd5e1",
            linewidth=1.2,
            zorder=2,
        )
    )
    ax.text(13.32, 7.12, "ESP32-S3\nWROOM-1\n(N16R8)", fontsize=8.2, fontweight="bold", color="#0f172a", ha="center", va="center", zorder=3)
    ax.text(13.02, 8.22, "ESP32-S3-DevKitC-1 (v1.0)", fontsize=9.8, fontweight="bold", color="#f8fafc", ha="center", va="center", zorder=4)

    # Onboard RGB LED callout
    ax.add_patch(patches.Circle((13.32, 4.70), 0.34, facecolor="#a855f7", edgecolor="#f8fafc", linewidth=2.0, zorder=3))
    ax.add_patch(patches.Circle((13.32, 4.70), 0.16, facecolor="#e9d5ff", edgecolor="none", zorder=4))
    ax.text(
        13.55,
        3.82,
        "RGB LED Bawaan\n(GPIO 48)\nS1:Putih  S2:Kuning\nS3:Biru   S4:Ungu\nALLOW:Hijau DENY:Merah",
        fontsize=7.1,
        color="#f1f5f9",
        ha="center",
        va="center",
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#334155", edgecolor="#a855f7", linewidth=1.1),
        zorder=4,
    )

    # USB ports at bottom
    ax.add_patch(patches.Rectangle((11.65, 1.32), 0.85, 0.25, facecolor="#cbd5e1", edgecolor="#0f172a", zorder=3))
    ax.add_patch(patches.Rectangle((13.55, 1.32), 0.85, 0.25, facecolor="#cbd5e1", edgecolor="#0f172a", zorder=3))
    ax.text(12.07, 1.72, "UART", fontsize=7.0, color="#94a3b8", ha="center", va="center", zorder=3)
    ax.text(13.97, 1.72, "USB", fontsize=7.0, color="#94a3b8", ha="center", va="center", zorder=3)

    # ESP32 Left Header Pins (exact top-to-bottom order on DevKitC-1)
    esp_left_pins = {
        "3V3_1": ("3V3 (Pin 1)", 7.80, "#ef4444"),
        "3V3_2": ("3V3 (Pin 2)", 7.25, "#ef4444"),
        "GPIO4": ("GPIO 4 (SDA)", 6.70, "#2563eb"),
        "GPIO5": ("GPIO 5 (SCL)", 6.15, "#16a34a"),
        "GPIO6": ("GPIO 6 (BUZZER +)", 5.60, "#f97316"),
        "GPIO9": ("GPIO 9 (RST)", 5.05, "#ea580c"),
        "GPIO10": ("GPIO 10 (CS)", 4.48, "#db2777"),
        "GPIO11": ("GPIO 11 (MOSI)", 3.91, "#ca8a04"),
        "GPIO12": ("GPIO 12 (SCK)", 3.34, "#0891b2"),
        "GPIO13": ("GPIO 13 (MISO)", 2.77, "#7c3aed"),
        "GND_L": ("GND (Kiri Bawah)", 2.05, "#94a3b8"),
    }
    for key, (lbl, py, col) in esp_left_pins.items():
        ax.text(10.85, py, lbl, fontsize=7.8, fontweight="bold", color="#f8fafc", ha="left", va="center", zorder=4)

    # ESP32 Right Top & Bottom GND pins
    ax.text(15.22, 7.80, "GND\n(Kanan Atas)", fontsize=7.4, fontweight="bold", color="#f8fafc", ha="right", va="center", zorder=4)
    ax.text(15.22, 2.05, "GND\n(Kanan Bawah)", fontsize=7.4, fontweight="bold", color="#f8fafc", ha="right", va="center", zorder=4)

    # =========================================================================
    # 3B. MODULE: PASSIVE BUZZER (Middle-Top between OLED & RC522)
    # =========================================================================
    buz_box = patches.FancyBboxPatch(
        (5.55, 5.20),
        2.55,
        0.72,
        boxstyle="round,pad=0.08",
        facecolor="#334155",
        edgecolor="#0f172a",
        linewidth=1.5,
        zorder=4,
    )
    ax.add_patch(buz_box)
    ax.add_patch(patches.Circle((6.02, 5.56), 0.22, facecolor="#0f172a", edgecolor="#94a3b8", linewidth=1.2, zorder=5))
    ax.text(7.10, 5.66, "Passive Buzzer", fontsize=8.0, fontweight="bold", color="#ffffff", ha="center", va="center", zorder=5)
    ax.text(7.10, 5.40, "(+) GPIO 6 | (-) GND", fontsize=7.0, color="#fde68a", ha="center", va="center", zorder=5)
    # Buzzer (+) -> GPIO 6
    _draw_orthogonal_wire(ax, 8.10, 5.60, 10.65, 5.60, 9.40, "#f97316", "Buzzer (+)", (9.35, 5.78))
    # Buzzer (-) -> GND Kiri Bawah (routed neatly)
    ax.plot([8.10, 8.55, 8.55], [5.40, 5.40, 2.05], color="#f8fafc", linewidth=4.2, zorder=2)
    ax.plot([8.10, 8.55, 8.55], [5.40, 5.40, 2.05], color="#111827", linewidth=2.0, linestyle=":", zorder=3)
    ax.scatter([8.10, 8.55], [5.40, 2.05], color="#111827", s=34, zorder=5)

    # =========================================================================
    # 4. WIRES (Color-coded, non-overlapping routing channels)
    # =========================================================================
    # OLED -> ESP32
    _draw_orthogonal_wire(ax, 4.10, 7.80, 10.65, 7.80, 7.40, "#dc2626", "OLED VCC -> 3V3 (Merah)", (7.35, 7.98))
    # OLED GND routed cleanly over top to Right-Top GND
    gnd_xs = [4.10, 4.75, 4.75, 15.65, 15.65, 15.40]
    gnd_ys = [7.25, 7.25, 8.80, 8.80, 7.80, 7.80]
    ax.plot(gnd_xs, gnd_ys, color="#f8fafc", linewidth=5.2, solid_capstyle="round", solid_joinstyle="round", zorder=2)
    ax.plot(gnd_xs, gnd_ys, color="#111827", linewidth=2.6, solid_capstyle="round", solid_joinstyle="round", zorder=3)
    ax.scatter([4.10, 15.40], [7.25, 7.80], color="#111827", s=42, zorder=5, edgecolors="#0f172a", linewidths=0.7)
    ax.text(
        10.2,
        8.80,
        "OLED GND -> GND Kanan Atas (Hitam)",
        fontsize=7.8,
        fontweight="bold",
        color="#111827",
        ha="center",
        va="center",
        bbox=dict(boxstyle="round,pad=0.18", facecolor="#ffffff", edgecolor="#111827", linewidth=0.8),
        zorder=6,
    )

    _draw_orthogonal_wire(ax, 4.10, 6.70, 10.65, 6.70, 7.40, "#2563eb", "OLED SDA -> GPIO 4 (Biru)", (7.35, 6.88))
    _draw_orthogonal_wire(ax, 4.10, 6.15, 10.65, 6.15, 7.40, "#16a34a", "OLED SCL -> GPIO 5 (Hijau)", (7.35, 6.33))

    # RC522 -> ESP32 (distinct vertical x_mid channels so ZERO overlap)
    _draw_orthogonal_wire(ax, 4.10, 4.78, 10.65, 7.25, 5.15, "#dc2626", "RC522 VCC -> 3V3 (WAJIB 3.3V)", (7.85, 7.43))
    _draw_orthogonal_wire(ax, 4.10, 4.33, 10.65, 5.05, 5.85, "#ea580c", "RST -> GPIO 9", (7.40, 4.92))
    _draw_orthogonal_wire(ax, 4.10, 3.88, 10.65, 2.05, 6.45, "#111827", "GND -> GND", (8.10, 1.88))
    _draw_orthogonal_wire(ax, 4.10, 2.98, 10.65, 2.77, 7.10, "#7c3aed", "MISO -> GPIO 13", (8.85, 2.58))
    _draw_orthogonal_wire(ax, 4.10, 2.53, 10.65, 3.91, 7.75, "#ca8a04", "MOSI -> GPIO 11", (9.20, 4.08))
    _draw_orthogonal_wire(ax, 4.10, 2.08, 10.65, 3.34, 8.35, "#0891b2", "SCK -> GPIO 12", (9.45, 3.51))
    _draw_orthogonal_wire(ax, 4.10, 1.63, 10.65, 4.48, 9.00, "#db2777", "SS/SDA -> GPIO 10", (9.75, 4.65))

    # RC522 Pin 4 IRQ (NOT USED)
    ax.plot([4.10, 4.85], [3.43, 3.43], color="#94a3b8", linewidth=2.0, linestyle="--", zorder=3)
    ax.text(
        4.95,
        3.43,
        "X  TIDAK DIPAKAI (Kosong)",
        fontsize=7.6,
        fontweight="bold",
        color="#b91c1c",
        ha="left",
        va="center",
        bbox=dict(boxstyle="round,pad=0.18", facecolor="#fee2e2", edgecolor="#ef4444", linewidth=0.8),
        zorder=6,
    )

    # =========================================================================
    # 5. WARNING / NOTES BANNER (Bottom)
    # =========================================================================
    warn_box = patches.FancyBboxPatch(
        (0.45, 0.20),
        15.10,
        0.90,
        boxstyle="round,pad=0.10",
        facecolor="#fef3c7",
        edgecolor="#d97706",
        linewidth=1.4,
        zorder=2,
    )
    ax.add_patch(warn_box)
    ax.text(
        8.0,
        0.65,
        "PENTING:  (1) RC522 WAJIB ke 3V3 (JANGAN 5V)   |   (2) Pin 4 RC522 (IRQ) dibiarkan kosong\n"
        "(3) OLED ikuti tulisan putih di PCB (SDA -> GPIO 4, SCL -> GPIO 5, VCC -> 3V3)   |   (4) Hindari GPIO 35–37 (PSRAM)",
        fontsize=8.6,
        fontweight="bold",
        color="#78350f",
        ha="center",
        va="center",
        linespacing=1.45,
        zorder=3,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"[OK] Wiring diagram saved: {out_path}")


if __name__ == "__main__":
    workspace_out = Path(r"d:\UAS_Kriptografi\docs\wiring_diagram.png")
    artifact_out = Path(r"C:\Users\khair\.gemini\antigravity\brain\c3baba29-2db7-4da4-a669-ebc0e9e110f5\wiring_diagram.png")
    build_diagram(workspace_out)
    artifact_out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(workspace_out, artifact_out)
    print(f"[OK] Copied to artifact dir: {artifact_out}")

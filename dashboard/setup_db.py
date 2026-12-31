"""Initialize Laragon MySQL database (rfid_security_db) from init_db.sql."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pymysql
from dotenv import load_dotenv


def _load_env() -> None:
    env_path = Path(__file__).resolve().parent / ".env"
    load_dotenv(env_path)


def _split_sql_statements(sql_text: str) -> list[str]:
    lines: list[str] = []
    for line in sql_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("--") or not stripped:
            continue
        lines.append(line)
    cleaned = "\n".join(lines)
    return [stmt.strip() for stmt in cleaned.split(";") if stmt.strip()]


def main() -> int:
    _load_env()

    host = os.getenv("DB_HOST", "127.0.0.1")
    port = int(os.getenv("DB_PORT", "3306"))
    user = os.getenv("DB_USER", "root")
    password = os.getenv("DB_PASSWORD", "")
    db_name = os.getenv("DB_NAME", "rfid_security_db")

    sql_path = Path(__file__).resolve().parent / "init_db.sql"
    if not sql_path.exists():
        print(f"[ERROR] File SQL tidak ditemukan: {sql_path}")
        return 1

    statements = _split_sql_statements(sql_path.read_text(encoding="utf-8"))

    try:
        conn = pymysql.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            charset="utf8mb4",
            autocommit=True,
            connect_timeout=5,
        )
    except pymysql.err.OperationalError as exc:
        print(f"[ERROR] Tidak dapat terhubung ke MySQL Laragon ({host}:{port}): {exc}")
        print("Pastikan aplikasi Laragon sudah dibuka dan tombol 'Start All' sudah diklik (port 3306 aktif).")
        return 1

    try:
        with conn.cursor() as cur:
            for stmt in statements:
                cur.execute(stmt)

            cur.execute(f"USE `{db_name}`")
            cur.execute("SHOW FULL TABLES")
            tables = cur.fetchall()

            cur.execute("SELECT uid, owner_name, role, active FROM registered_cards ORDER BY id")
            cards = cur.fetchall()
    finally:
        conn.close()

    print(f"[OK] Database '{db_name}' berhasil diinisialisasi di MySQL Laragon ({host}:{port}).")
    print("\nDaftar Tabel & View:")
    for name, table_type in tables:
        print(f"  - {name} ({table_type})")

    print("\nKartu Awal (registered_cards):")
    for uid, owner, role, active in cards:
        status = "ACTIVE" if active else "INACTIVE"
        print(f"  - UID={uid} | Pemilik={owner} | Role={role} | {status}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

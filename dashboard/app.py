"""FastAPI Backend + MQTT Verifier + Laragon MySQL Storage for ESP32-S3 RFID Security."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
import pymysql
import pymysql.cursors
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
load_dotenv(BASE_DIR / ".env")

DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "rfid_security_db")

MQTT_HOST = os.getenv("MQTT_HOST", "127.0.0.1")
MQTT_PORT = int(os.getenv("MQTT_PORT", "1883"))
HMAC_SECRET_HEX = os.getenv("HMAC_SECRET_KEY", "").strip()
if not HMAC_SECRET_HEX or len(HMAC_SECRET_HEX) != 64:
    raise RuntimeError(
        "HMAC_SECRET_KEY belum diatur di dashboard/.env (harus berupa 64 karakter hex / 256-bit)."
    )
try:
    HMAC_KEY_BYTES = bytes.fromhex(HMAC_SECRET_HEX)
except ValueError as exc:
    raise RuntimeError("HMAC_SECRET_KEY di dashboard/.env bukan hex valid (64 karakter hex).") from exc
REPLAY_WINDOW_SEC = int(os.getenv("REPLAY_WINDOW_SEC", "30"))

VALID_SCENARIOS = {"S1", "S2", "S3", "S4"}
VALID_ATTACK_TYPES = {"SPOOFING", "TAMPERING", "REPLAY"}

_nonce_lock = threading.Lock()
_seen_nonces: dict[str, int] = {}
_mqtt_client: mqtt.Client | None = None
_mqtt_connected = False


def get_db() -> pymysql.Connection:
    return pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
        connect_timeout=5,
    )


def compute_hmac_hex(
    device_id: str,
    scenario: str,
    uid: str,
    seq: int,
    ts: int,
    nonce: str,
) -> str:
    canonical = f"{device_id}|{scenario}|{uid}|{seq}|{ts}|{nonce}".encode("utf-8")
    return hmac.new(HMAC_KEY_BYTES, canonical, hashlib.sha256).hexdigest()


def _check_and_store_nonce(nonce: str, now_ts: int) -> bool:
    """Return True if nonce is fresh (not seen within replay window), False if duplicate."""
    cutoff = now_ts - (REPLAY_WINDOW_SEC * 2)
    with _nonce_lock:
        expired = [k for k, v in _seen_nonces.items() if v < cutoff]
        for k in expired:
            _seen_nonces.pop(k, None)

        if nonce in _seen_nonces:
            return False
        _seen_nonces[nonce] = now_ts
        return True


def _is_card_active(uid: str) -> tuple[bool, str]:
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT owner_name, role, active FROM registered_cards WHERE uid = %s",
                    (uid,),
                )
                row = cur.fetchone()
        finally:
            conn.close()
    except Exception as exc:
        return False, f"Database lookup error: {exc}"

    if not row:
        return False, "UID tidak terdaftar"
    if not int(row["active"]):
        return False, f"Kartu dinonaktifkan ({row['owner_name']})"
    return True, f"Akses sah ({row['owner_name']} - {row['role']})"


def _save_access_log(entry: dict[str, Any]) -> None:
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO access_logs (
                      scenario, device_id, uid, seq, payload_bytes, hmac_us,
                      mem_used_bytes, tls_enabled, hmac_present, hmac_valid,
                      replay_detected, decision, reason, hmac_hex, raw_payload
                    ) VALUES (
                      %(scenario)s, %(device_id)s, %(uid)s, %(seq)s, %(payload_bytes)s, %(hmac_us)s,
                      %(mem_used_bytes)s, %(tls_enabled)s, %(hmac_present)s, %(hmac_valid)s,
                      %(replay_detected)s, %(decision)s, %(reason)s, %(hmac_hex)s, %(raw_payload)s
                    )
                    """,
                    entry,
                )
        finally:
            conn.close()
    except Exception as exc:
        print(f"[DB ERROR] Gagal menyimpan access_log: {exc}")


def process_mqtt_access(topic: str, payload_raw: bytes) -> dict[str, Any]:
    raw_text = payload_raw.decode("utf-8", errors="replace")
    payload_bytes = len(payload_raw)
    topic_scenario = topic.rsplit("/", 1)[-1].upper()
    now_ts = int(time.time())

    try:
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("JSON root must be an object")
    except Exception as exc:
        return {
            "scenario": topic_scenario if topic_scenario in VALID_SCENARIOS else "S1",
            "device_id": "unknown",
            "uid": "INVALID",
            "seq": 0,
            "decision": "DENY",
            "reason": f"Malformed JSON payload: {exc}",
        }

    scenario = str(data.get("scenario", topic_scenario)).upper()
    if scenario not in VALID_SCENARIOS:
        scenario = topic_scenario if topic_scenario in VALID_SCENARIOS else "S1"

    device_id = str(data.get("device_id", "esp32s3-01")).strip()[:50] or "esp32s3-01"
    uid = str(data.get("uid", "")).strip().upper()[:32]
    try:
        seq = int(data.get("seq", 0))
    except (TypeError, ValueError):
        seq = 0
    try:
        hmac_us = int(data.get("hmac_us", 0))
    except (TypeError, ValueError):
        hmac_us = 0
    try:
        mem_used_bytes = int(data.get("mem_used_bytes", 0))
    except (TypeError, ValueError):
        mem_used_bytes = 0

    tls_enabled = 1 if scenario in ("S3", "S4") else 0
    hmac_required = scenario in ("S2", "S4")

    provided_hmac = str(data.get("hmac", "")).strip().lower()
    hmac_present = 1 if provided_hmac else 0
    hmac_valid = 0
    replay_detected = 0
    decision = "DENY"
    reason = ""

    if not uid:
        reason = "UID kosong"
    elif hmac_required:
        nonce = str(data.get("nonce", "")).strip()
        ts_raw = data.get("ts")
        try:
            ts_val = int(ts_raw)
        except (TypeError, ValueError):
            ts_val = None

        if not provided_hmac or not nonce or ts_val is None:
            reason = "Field HMAC/ts/nonce tidak lengkap"
        else:
            expected_hmac = compute_hmac_hex(device_id, scenario, uid, seq, ts_val, nonce)
            if not hmac.compare_digest(provided_hmac, expected_hmac):
                reason = "HMAC-SHA256 tidak valid (indikasi tampering/spoofing)"
            else:
                hmac_valid = 1
                if abs(now_ts - ts_val) > REPLAY_WINDOW_SEC:
                    replay_detected = 1
                    reason = f"Replay attack terdeteksi (timestamp kedaluwarsa > {REPLAY_WINDOW_SEC}s)"
                elif not _check_and_store_nonce(nonce, now_ts):
                    replay_detected = 1
                    reason = "Replay attack terdeteksi (nonce duplikat)"
                else:
                    card_ok, card_reason = _is_card_active(uid)
                    if card_ok:
                        decision = "ALLOW"
                        reason = f"{card_reason} [HMAC OK]"
                    else:
                        reason = card_reason
    else:
        # S1 atau S3: tanpa validasi HMAC/anti-replay
        card_ok, card_reason = _is_card_active(uid)
        if card_ok:
            decision = "ALLOW"
            reason = card_reason
        else:
            reason = card_reason

    log_entry = {
        "scenario": scenario,
        "device_id": device_id,
        "uid": uid or "EMPTY",
        "seq": seq,
        "payload_bytes": payload_bytes,
        "hmac_us": hmac_us,
        "mem_used_bytes": mem_used_bytes,
        "tls_enabled": tls_enabled,
        "hmac_present": hmac_present,
        "hmac_valid": hmac_valid,
        "replay_detected": replay_detected,
        "decision": decision,
        "reason": reason[:120],
        "hmac_hex": provided_hmac[:64] if provided_hmac else None,
        "raw_payload": raw_text,
    }
    _save_access_log(log_entry)

    return {
        "scenario": scenario,
        "device_id": device_id,
        "uid": uid,
        "seq": seq,
        "decision": decision,
        "reason": reason[:120],
        "ts": now_ts,
    }


def _on_mqtt_connect(
    client: mqtt.Client,
    userdata: Any,
    flags: mqtt.ConnectFlags,
    reason_code: mqtt.ReasonCode,
    properties: mqtt.Properties | None = None,
) -> None:
    global _mqtt_connected
    _mqtt_connected = not reason_code.is_failure
    if _mqtt_connected:
        client.subscribe("rfid/access/+", qos=1)
        client.subscribe("rfid/system/time_req", qos=0)
        client.publish("rfid/system/time", str(int(time.time())), qos=0, retain=True)
        print(f"[MQTT] Terhubung ke broker {MQTT_HOST}:{MQTT_PORT}, subscribe rfid/access/+")
    else:
        print(f"[MQTT] Gagal konek: {reason_code}")


def _on_mqtt_disconnect(
    client: mqtt.Client,
    userdata: Any,
    disconnect_flags: mqtt.DisconnectFlags,
    reason_code: mqtt.ReasonCode,
    properties: mqtt.Properties | None = None,
) -> None:
    global _mqtt_connected
    _mqtt_connected = False
    print(f"[MQTT] Terputus dari broker: {reason_code}")


def _on_mqtt_message(
    client: mqtt.Client,
    userdata: Any,
    msg: mqtt.MQTTMessage,
) -> None:
    if msg.topic == "rfid/system/time_req":
        client.publish("rfid/system/time", str(int(time.time())), qos=0, retain=True)
        return

    if msg.topic.startswith("rfid/access/"):
        resp = process_mqtt_access(msg.topic, msg.payload)
        resp_topic = f"rfid/response/{resp['device_id']}"
        client.publish(resp_topic, json.dumps(resp), qos=1)


def _start_mqtt() -> None:
    global _mqtt_client
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id="rfid-fastapi-verifier",
    )
    client.on_connect = _on_mqtt_connect
    client.on_disconnect = _on_mqtt_disconnect
    client.on_message = _on_mqtt_message
    try:
        client.connect_async(MQTT_HOST, MQTT_PORT, keepalive=30)
        client.loop_start()
        _mqtt_client = client
    except Exception as exc:
        print(f"[MQTT WARNING] Tidak bisa memulai koneksi MQTT ({MQTT_HOST}:{MQTT_PORT}): {exc}")


def _stop_mqtt() -> None:
    global _mqtt_client, _mqtt_connected
    if _mqtt_client is not None:
        _mqtt_client.loop_stop()
        _mqtt_client.disconnect()
        _mqtt_client = None
    _mqtt_connected = False


@asynccontextmanager
async def lifespan(app: FastAPI):
    _start_mqtt()
    try:
        yield
    finally:
        _stop_mqtt()


app = FastAPI(
    title="ESP32-S3 RFID Security Dashboard (UAS Model B)",
    version="1.0.0",
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class CardCreate(BaseModel):
    uid: str
    owner_name: str
    role: str = "User"
    active: int = 1


class AttackLogCreate(BaseModel):
    scenario: str
    attack_type: str
    target_uid: str
    broker_port: int
    server_decision: str
    blocked: int
    reason: str
    raw_payload: str


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    db_ok = False
    db_error = None
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                db_ok = True
        finally:
            conn.close()
    except Exception as exc:
        db_error = str(exc)

    return {
        "status": "ok" if db_ok else "degraded",
        "mysql_connected": db_ok,
        "mysql_error": db_error,
        "mqtt_connected": _mqtt_connected,
        "mqtt_host": MQTT_HOST,
        "mqtt_port": MQTT_PORT,
        "server_time": int(time.time()),
    }


@app.get("/api/stats")
def get_stats() -> dict[str, Any]:
    summary_map: dict[str, dict[str, Any]] = {
        sc: {
            "scenario": sc,
            "total_tx": 0,
            "avg_payload_bytes": 0.0,
            "avg_hmac_us": 0.0,
            "avg_mem_used_bytes": 0.0,
            "allow_count": 0,
            "deny_count": 0,
            "replay_blocked_count": 0,
        }
        for sc in ("S1", "S2", "S3", "S4")
    }
    attack_summary: dict[str, Any] = {"total": 0, "blocked": 0, "bypassed": 0}

    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM v_scenario_summary")
                for row in cur.fetchall():
                    sc = row["scenario"]
                    summary_map[sc] = {
                        "scenario": sc,
                        "total_tx": int(row["total_tx"] or 0),
                        "avg_payload_bytes": float(row["avg_payload_bytes"] or 0.0),
                        "avg_hmac_us": float(row["avg_hmac_us"] or 0.0),
                        "avg_mem_used_bytes": float(row["avg_mem_used_bytes"] or 0.0),
                        "allow_count": int(row["allow_count"] or 0),
                        "deny_count": int(row["deny_count"] or 0),
                        "replay_blocked_count": int(row["replay_blocked_count"] or 0),
                    }

                cur.execute(
                    """
                    SELECT
                      COUNT(*) AS total,
                      SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END) AS blocked,
                      SUM(CASE WHEN blocked = 0 THEN 1 ELSE 0 END) AS bypassed
                    FROM attack_logs
                    """
                )
                atk = cur.fetchone() or {}
                attack_summary = {
                    "total": int(atk.get("total") or 0),
                    "blocked": int(atk.get("blocked") or 0),
                    "bypassed": int(atk.get("bypassed") or 0),
                }
        finally:
            conn.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc

    return {
        "scenarios": [summary_map[sc] for sc in ("S1", "S2", "S3", "S4")],
        "attacks": attack_summary,
    }


@app.get("/api/logs")
def get_logs(
    scenario: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                if scenario and scenario.upper() in VALID_SCENARIOS:
                    cur.execute(
                        """
                        SELECT id, DATE_FORMAT(created_at, '%%Y-%%m-%%d %%H:%%i:%%s.%%f') AS created_at,
                               scenario, device_id, uid, seq, payload_bytes, hmac_us, mem_used_bytes,
                               tls_enabled, hmac_present, hmac_valid, replay_detected,
                               decision, reason, hmac_hex, raw_payload
                        FROM access_logs
                        WHERE scenario = %s
                        ORDER BY id DESC
                        LIMIT %s
                        """,
                        (scenario.upper(), limit),
                    )
                else:
                    cur.execute(
                        """
                        SELECT id, DATE_FORMAT(created_at, '%%Y-%%m-%%d %%H:%%i:%%s.%%f') AS created_at,
                               scenario, device_id, uid, seq, payload_bytes, hmac_us, mem_used_bytes,
                               tls_enabled, hmac_present, hmac_valid, replay_detected,
                               decision, reason, hmac_hex, raw_payload
                        FROM access_logs
                        ORDER BY id DESC
                        LIMIT %s
                        """,
                        (limit,),
                    )
                return cur.fetchall()
        finally:
            conn.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc


@app.get("/api/attacks")
def get_attacks(limit: int = Query(default=100, ge=1, le=500)) -> list[dict[str, Any]]:
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, DATE_FORMAT(created_at, '%%Y-%%m-%%d %%H:%%i:%%s.%%f') AS created_at,
                           scenario, attack_type, target_uid, broker_port,
                           server_decision, blocked, reason, raw_payload
                    FROM attack_logs
                    ORDER BY id DESC
                    LIMIT %s
                    """,
                    (limit,),
                )
                return cur.fetchall()
        finally:
            conn.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc


@app.post("/api/attack-log")
def create_attack_log(item: AttackLogCreate) -> dict[str, Any]:
    scenario = item.scenario.upper()
    attack_type = item.attack_type.upper()
    decision = item.server_decision.upper()
    if scenario not in VALID_SCENARIOS:
        raise HTTPException(status_code=400, detail="Invalid scenario")
    if attack_type not in VALID_ATTACK_TYPES:
        raise HTTPException(status_code=400, detail="Invalid attack_type")
    if decision not in ("ALLOW", "DENY"):
        raise HTTPException(status_code=400, detail="Invalid server_decision")

    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO attack_logs (
                      scenario, attack_type, target_uid, broker_port,
                      server_decision, blocked, reason, raw_payload
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        scenario,
                        attack_type,
                        item.target_uid.upper()[:32],
                        item.broker_port,
                        decision,
                        1 if item.blocked else 0,
                        item.reason[:120],
                        item.raw_payload,
                    ),
                )
                return {"ok": True, "id": cur.lastrowid}
        finally:
            conn.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc


@app.get("/api/cards")
def list_cards() -> list[dict[str, Any]]:
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, uid, owner_name, role, active,
                           DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') AS created_at
                    FROM registered_cards
                    ORDER BY id ASC
                    """
                )
                return cur.fetchall()
        finally:
            conn.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc


@app.post("/api/cards")
def upsert_card(card: CardCreate) -> dict[str, Any]:
    uid = card.uid.strip().upper().replace(" ", "")
    if not uid or len(uid) > 32:
        raise HTTPException(status_code=400, detail="UID tidak valid")

    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO registered_cards (uid, owner_name, role, active)
                    VALUES (%s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                      owner_name = VALUES(owner_name),
                      role = VALUES(role),
                      active = VALUES(active)
                    """,
                    (uid, card.owner_name.strip()[:100], card.role.strip()[:50], 1 if card.active else 0),
                )
                return {"ok": True, "uid": uid}
        finally:
            conn.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc


@app.delete("/api/cards/{uid}")
def delete_card(uid: str) -> dict[str, Any]:
    clean_uid = uid.strip().upper()
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM registered_cards WHERE uid = %s", (clean_uid,))
                if cur.rowcount == 0:
                    raise HTTPException(status_code=404, detail="UID tidak ditemukan")
                return {"ok": True, "deleted": clean_uid}
        finally:
            conn.close()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc


@app.get("/api/export.csv")
def export_csv() -> StreamingResponse:
    try:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s.%f') AS created_at,
                           scenario, device_id, uid, seq, payload_bytes, hmac_us, mem_used_bytes,
                           tls_enabled, hmac_present, hmac_valid, replay_detected,
                           decision, reason, hmac_hex
                    FROM access_logs
                    ORDER BY id ASC
                    """
                )
                rows = cur.fetchall()
        finally:
            conn.close()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}") from exc

    output = io.StringIO()
    fieldnames = [
        "id",
        "created_at",
        "scenario",
        "device_id",
        "uid",
        "seq",
        "payload_bytes",
        "hmac_us",
        "mem_used_bytes",
        "tls_enabled",
        "hmac_present",
        "hmac_valid",
        "replay_detected",
        "decision",
        "reason",
        "hmac_hex",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)

    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=rfid_access_logs.csv"},
    )

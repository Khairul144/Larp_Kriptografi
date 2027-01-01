"""Controlled attack simulation tests (Spoofing, Tampering, Replay) across S1-S4."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import ssl
import sys
import threading
import time
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = ROOT_DIR / "dashboard" / ".env"
CA_CERT_PATH = ROOT_DIR / "broker" / "certs" / "ca.crt"
load_dotenv(ENV_PATH)

MQTT_HOST = os.getenv("MQTT_HOST", "127.0.0.1")
MQTT_PORT = int(os.getenv("MQTT_PORT", "1883"))
MQTT_TLS_PORT = int(os.getenv("MQTT_TLS_PORT", "8883"))
HMAC_SECRET_HEX = os.getenv("HMAC_SECRET_KEY", "").strip()
if not HMAC_SECRET_HEX or len(HMAC_SECRET_HEX) != 64:
    raise RuntimeError(
        "HMAC_SECRET_KEY belum diatur di dashboard/.env (harus berupa 64 karakter hex / 256-bit)."
    )
try:
    HMAC_KEY_BYTES = bytes.fromhex(HMAC_SECRET_HEX)
except ValueError as exc:
    raise RuntimeError("HMAC_SECRET_KEY di dashboard/.env bukan hex valid (64 karakter hex).") from exc
API_BASE = "http://127.0.0.1:8000"

TEST_DEVICE_ID = "esp32s3-attacker"
VALID_UID_1 = "A1B2C3D4"
VALID_UID_2 = "DEADBEEF"


def compute_hmac_hex(device_id: str, scenario: str, uid: str, seq: int, ts: int, nonce: str) -> str:
    canonical = f"{device_id}|{scenario}|{uid}|{seq}|{ts}|{nonce}".encode("utf-8")
    return hmac.new(HMAC_KEY_BYTES, canonical, hashlib.sha256).hexdigest()


def publish_and_wait_response(scenario: str, payload: dict[str, Any], use_tls: bool, timeout_sec: float = 5.0) -> dict[str, Any]:
    port = MQTT_TLS_PORT if use_tls else MQTT_PORT
    topic = f"rfid/access/{scenario}"
    resp_topic = f"rfid/response/{TEST_DEVICE_ID}"

    evt = threading.Event()
    result_box: dict[str, Any] = {}

    def on_connect(client, userdata, flags, reason_code, properties=None):
        if not reason_code.is_failure:
            client.subscribe(resp_topic, qos=1)

    def on_subscribe(client, userdata, mid, reason_codes, properties=None):
        client.publish(topic, json.dumps(payload), qos=1)

    def on_message(client, userdata, msg):
        try:
            data = json.loads(msg.payload.decode("utf-8"))
            if data.get("scenario") == scenario and int(data.get("seq", -1)) == int(payload.get("seq", -2)):
                result_box["response"] = data
                evt.set()
        except Exception:
            pass

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"attacker-{uuid.uuid4().hex[:8]}",
    )
    client.on_connect = on_connect
    client.on_subscribe = on_subscribe
    client.on_message = on_message

    if use_tls:
        if not CA_CERT_PATH.exists():
            raise FileNotFoundError(f"CA cert not found: {CA_CERT_PATH}")
        client.tls_set(ca_certs=str(CA_CERT_PATH), cert_reqs=ssl.CERT_REQUIRED, tls_version=ssl.PROTOCOL_TLS_CLIENT)

    client.connect(MQTT_HOST, port, keepalive=15)
    client.loop_start()
    try:
        if not evt.wait(timeout=timeout_sec):
            raise TimeoutError(f"Timeout waiting for backend response on {resp_topic} (scenario={scenario}, port={port})")
        return result_box["response"]
    finally:
        client.loop_stop()
        client.disconnect()


def post_attack_log(
    scenario: str,
    attack_type: str,
    target_uid: str,
    broker_port: int,
    decision: str,
    reason: str,
    payload: dict[str, Any],
) -> None:
    body = json.dumps(
        {
            "scenario": scenario,
            "attack_type": attack_type,
            "target_uid": target_uid,
            "broker_port": broker_port,
            "server_decision": decision,
            "blocked": 1 if decision == "DENY" else 0,
            "reason": reason,
            "raw_payload": json.dumps(payload),
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{API_BASE}/api/attack-log",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Failed posting attack_log: HTTP {resp.status}")


def build_legit_payload(scenario: str, uid: str, seq: int) -> dict[str, Any]:
    now_ts = int(time.time())
    nonce = uuid.uuid4().hex[:16]
    payload: dict[str, Any] = {
        "device_id": TEST_DEVICE_ID,
        "scenario": scenario,
        "uid": uid,
        "seq": seq,
        "hmac_us": 0,
        "mem_used_bytes": 42000,
    }
    if scenario in ("S2", "S4"):
        payload["ts"] = now_ts
        payload["nonce"] = nonce
        payload["hmac"] = compute_hmac_hex(TEST_DEVICE_ID, scenario, uid, seq, now_ts, nonce)
    return payload


def run_all_attacks() -> int:
    # Check backend health first
    try:
        with urllib.request.urlopen(f"{API_BASE}/api/health", timeout=5) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        if not health.get("mysql_connected") or not health.get("mqtt_connected"):
            print(f"[ERROR] Backend belum siap penuh: {health}")
            return 1
    except Exception as exc:
        print(f"[ERROR] Backend FastAPI di {API_BASE} tidak terjangkau: {exc}")
        return 1

    results: list[tuple[str, str, int, str, str, str]] = []
    seq_counter = int(time.time()) % 10000

    for scenario in ("S1", "S2", "S3", "S4"):
        use_tls = scenario in ("S3", "S4")
        port = MQTT_TLS_PORT if use_tls else MQTT_PORT

        # 1. SPOOFING: Penyerang menyamar mengirim UID valid tanpa mengetahui kunci HMAC
        seq_counter += 1
        spoof_payload: dict[str, Any] = {
            "device_id": TEST_DEVICE_ID,
            "scenario": scenario,
            "uid": VALID_UID_1,
            "seq": seq_counter,
            "hmac_us": 0,
            "mem_used_bytes": 0,
        }
        if scenario in ("S2", "S4"):
            spoof_payload["ts"] = int(time.time())
            spoof_payload["nonce"] = uuid.uuid4().hex[:16]
            spoof_payload["hmac"] = "0" * 64  # HMAC palsu

        resp_spoof = publish_and_wait_response(scenario, spoof_payload, use_tls)
        post_attack_log(
            scenario,
            "SPOOFING",
            VALID_UID_1,
            port,
            resp_spoof["decision"],
            resp_spoof["reason"],
            spoof_payload,
        )
        results.append(
            (
                scenario,
                "SPOOFING",
                port,
                resp_spoof["decision"],
                "BLOCKED" if resp_spoof["decision"] == "DENY" else "BYPASSED",
                resp_spoof["reason"],
            )
        )

        # 2. TAMPERING: Payload sah dimodifikasi UID-nya (A1B2C3D4 -> DEADBEEF) tanpa update HMAC
        seq_counter += 1
        tamper_payload = build_legit_payload(scenario, VALID_UID_1, seq_counter)
        tamper_payload["uid"] = VALID_UID_2  # Ubah UID ke kartu terdaftar lain
        resp_tamper = publish_and_wait_response(scenario, tamper_payload, use_tls)
        post_attack_log(
            scenario,
            "TAMPERING",
            VALID_UID_2,
            port,
            resp_tamper["decision"],
            resp_tamper["reason"],
            tamper_payload,
        )
        results.append(
            (
                scenario,
                "TAMPERING",
                port,
                resp_tamper["decision"],
                "BLOCKED" if resp_tamper["decision"] == "DENY" else "BYPASSED",
                resp_tamper["reason"],
            )
        )

        # 3. REPLAY: Kirim paket sah sekali, lalu ulangi persis paket yang sama
        seq_counter += 1
        legit_payload = build_legit_payload(scenario, VALID_UID_1, seq_counter)
        first_resp = publish_and_wait_response(scenario, legit_payload, use_tls)
        if first_resp["decision"] != "ALLOW":
            print(f"[WARNING] Paket sah awal untuk uji Replay pada {scenario} ditolak: {first_resp}")
        time.sleep(0.3)
        replay_resp = publish_and_wait_response(scenario, legit_payload, use_tls)
        post_attack_log(
            scenario,
            "REPLAY",
            VALID_UID_1,
            port,
            replay_resp["decision"],
            replay_resp["reason"],
            legit_payload,
        )
        results.append(
            (
                scenario,
                "REPLAY",
                port,
                replay_resp["decision"],
                "BLOCKED" if replay_resp["decision"] == "DENY" else "BYPASSED",
                replay_resp["reason"],
            )
        )

    print("\n" + "=" * 96)
    print(f"{'Skenario':<8} | {'Serangan':<10} | {'Port':<5} | {'Keputusan':<9} | {'Status':<8} | {'Keterangan'}")
    print("-" * 96)
    for sc, atk, port, dec, status, reason in results:
        print(f"{sc:<8} | {atk:<10} | {port:<5} | {dec:<9} | {status:<8} | {reason}")
    print("=" * 96)
    return 0


if __name__ == "__main__":
    sys.exit(run_all_attacks())

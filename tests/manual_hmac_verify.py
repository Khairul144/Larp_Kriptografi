"""Step-by-step manual HMAC-SHA256 verification script (UAS Model B poin 3c)."""

from __future__ import annotations

import hashlib
import hmac


def main() -> None:
    # Potongan data kecil (UID kartu uji) dan kunci pendek untuk contoh perhitungan manual
    key_text = "KUNCI_UJI_RFID"
    message_text = "A1B2C3D4"

    key_bytes = key_text.encode("ascii")
    msg_bytes = message_text.encode("ascii")
    block_size = 64  # Ukuran blok SHA-256 = 64 byte (512 bit)

    # Langkah 1: Key Padding (K' sepanjang 64 byte dengan trailing 0x00)
    if len(key_bytes) > block_size:
        key_prime = hashlib.sha256(key_bytes).digest()
    else:
        key_prime = key_bytes
    key_padded = key_prime + b"\x00" * (block_size - len(key_prime))

    # Langkah 2: Bentuk konstanta ipad (0x36 * 64) dan opad (0x5c * 64)
    ipad = bytes([0x36] * block_size)
    opad = bytes([0x5C] * block_size)

    # Langkah 3: Hitung K' XOR ipad dan K' XOR opad
    k_xor_ipad = bytes(b ^ 0x36 for b in key_padded)
    k_xor_opad = bytes(b ^ 0x5C for b in key_padded)

    # Langkah 4: Inner Hash = SHA256((K' XOR ipad) || Message)
    inner_input = k_xor_ipad + msg_bytes
    inner_hash = hashlib.sha256(inner_input).digest()

    # Langkah 5: Outer Hash = SHA256((K' XOR opad) || Inner Hash)
    outer_input = k_xor_opad + inner_hash
    outer_hash = hashlib.sha256(outer_input).digest()

    # Referensi library standar Python hmac
    stdlib_hmac = hmac.new(key_bytes, msg_bytes, hashlib.sha256).hexdigest()
    manual_hmac = outer_hash.hex()

    print("=" * 76)
    print("VERIFIKASI PERHITUNGAN MANUAL HMAC-SHA256 (MODEL B POIN 3c)")
    print("=" * 76)
    print(f"Kunci K (ASCII)   : {key_text!r} -> hex: {key_bytes.hex().upper()} ({len(key_bytes)} byte)")
    print(f"Pesan M (UID)     : {message_text!r} -> hex: {msg_bytes.hex().upper()} ({len(msg_bytes)} byte)")
    print(f"Ukuran Blok B     : {block_size} byte (512 bit)")
    print("-" * 76)
    print(f"1. K' (64 byte)   :\n   {key_padded.hex().upper()}")
    print(f"2. K' XOR ipad    (byte 0x36):\n   {k_xor_ipad.hex().upper()}")
    print(f"3. Inner Input    ((K' XOR ipad) || M, {len(inner_input)} byte):\n   {inner_input.hex().upper()}")
    print(f"4. Inner SHA-256  :\n   {inner_hash.hex().upper()}")
    print(f"5. K' XOR opad    (byte 0x5c):\n   {k_xor_opad.hex().upper()}")
    print(f"6. Outer Input    ((K' XOR opad) || Inner, {len(outer_input)} byte):\n   {outer_input.hex().upper()}")
    print(f"7. Outer SHA-256  :\n   {manual_hmac.upper()}")
    print("-" * 76)
    print(f"hmac.new stdlib   : {stdlib_hmac.upper()}")

    assert manual_hmac == stdlib_hmac, "Mismatch between manual steps and hmac.new!"
    print("STATUS            : VERIFIED: 100% MATCH")
    print("=" * 76)


if __name__ == "__main__":
    main()

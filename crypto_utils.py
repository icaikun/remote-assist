"""End-to-End Encryption (AES-256-CBC + HMAC-SHA256, Encrypt-then-MAC)
and binary-safe envelope helpers for Remote Assist.

Wire format of every encrypted payload:
    IV (16 bytes) || AES-256-CBC-PKCS7(enc_key, IV, plaintext) || HMAC-SHA256(mac_key, IV || ct) (32 bytes)

Key derivation from per-session secret K (never sent over HTTP):
    enc_key = SHA256((K + ":enc").encode("ascii"))                              # 32 raw bytes (AES-256)
    mac_key = SHA256((K + ":mac").encode("ascii")).hexdigest().encode("ascii")  # 64 ASCII bytes (HMAC-SHA256)

Interoperable across:
- Python `cryptography` (host server)
- Windows PowerShell built-in .NET `Aes` + `HMACSHA256` (Windows client)
- macOS / Linux built-in `openssl enc -aes-256-cbc` + `openssl dgst -sha256 -hmac` (Unix client)
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Tuple

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def derive_keys(secret: str) -> Tuple[bytes, bytes]:
    """Derive independent AES-256 encryption key and HMAC-SHA256 MAC key."""
    enc_key = hashlib.sha256(f"{secret}:enc".encode("ascii")).digest()
    mac_key_hex = hashlib.sha256(f"{secret}:mac".encode("ascii")).hexdigest()
    return enc_key, mac_key_hex.encode("ascii")


def encrypt_blob(secret: str, plaintext: bytes) -> bytes:
    """Encrypt plaintext with AES-256-CBC (random 16B IV) + HMAC-SHA256 (Encrypt-then-MAC)."""
    enc_key, mac_key = derive_keys(secret)
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    enc = cipher.encryptor()
    ct = enc.update(padded) + enc.finalize()
    iv_ct = iv + ct
    tag = hmac.new(mac_key, iv_ct, hashlib.sha256).digest()
    return iv_ct + tag


def decrypt_blob(secret: str, blob: bytes) -> bytes:
    """Verify HMAC-SHA256 in constant time, then decrypt AES-256-CBC payload."""
    if len(blob) < 64 or (len(blob) - 48) % 16 != 0:
        raise ValueError("Invalid encrypted envelope length")
    enc_key, mac_key = derive_keys(secret)
    iv_ct = blob[:-32]
    tag = blob[-32:]
    expected = hmac.new(mac_key, iv_ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("HMAC verification failed (wrong key or tampered payload)")
    iv = iv_ct[:16]
    ct = iv_ct[16:]
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def pack_envelope(headers: dict[str, str], payload: bytes = b"") -> bytes:
    """Pack ASCII headers + raw binary payload separated by LF-LF."""
    lines = []
    for k, v in headers.items():
        clean_v = str(v).replace("\r", "").replace("\n", " ")
        lines.append(f"{k}: {clean_v}")
    head = ("\n".join(lines) + "\n\n").encode("utf-8")
    return head + payload


def unpack_envelope(data: bytes) -> Tuple[dict[str, str], bytes]:
    """Unpack header dict + raw binary payload."""
    sep = data.find(b"\n\n")
    if sep == -1:
        raise ValueError("Malformed envelope (missing header/body separator)")
    head_bytes = data[:sep]
    body = data[sep + 2 :]
    headers: dict[str, str] = {}
    for line in head_bytes.decode("utf-8", errors="replace").split("\n"):
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers, body


if __name__ == "__main__":
    import secrets

    k = secrets.token_hex(16)
    sample = pack_envelope({"type": "exec", "desc": "test"}, b"hello \xe4\xb8\xad\xe6\x96\x87 \x00\xff")
    enc = encrypt_blob(k, sample)
    dec = decrypt_blob(k, enc)
    assert dec == sample, "Roundtrip mismatch"

    # Tamper detection test
    tampered = bytearray(enc)
    tampered[20] ^= 0xFF
    try:
        decrypt_blob(k, bytes(tampered))
        raise AssertionError("Tampered blob should have been rejected")
    except ValueError:
        pass

    print("crypto_utils self-test PASSED")

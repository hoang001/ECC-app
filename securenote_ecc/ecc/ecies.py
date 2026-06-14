from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .curve import Curve
from .point import Point
from .serialization import b64d, b64e, fingerprint, int_to_bytes
from .trace import TraceLogger


APP_VERSION = "SecureNote-ECC-v1"
ALGORITHM = "ECIES-ECDH-HKDF-SHA512-AES-256-GCM"
AES_GCM_TAG_SIZE = 16


@dataclass(frozen=True)
class ECIESPayload:
    algorithm: str
    curve_name: str
    rx: int
    ry: int
    ciphertext: str
    tag: str
    timestamp: int
    recipient_fingerprint: str
    salt: str = ""
    nonce: str = ""
    aad: str = ""

    def ephemeral_point(self) -> Point:
        return Point(self.rx, self.ry)

    def to_dict(self) -> dict:
        return {
            "algorithm": self.algorithm,
            "curve_name": self.curve_name,
            "rx": hex(self.rx),
            "ry": hex(self.ry),
            "salt": self.salt,
            "nonce": self.nonce,
            "aad": self.aad,
            "ciphertext": self.ciphertext,
            "tag": self.tag,
            "timestamp": self.timestamp,
            "recipient_fingerprint": self.recipient_fingerprint,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ECIESPayload":
        return cls(
            data["algorithm"],
            data["curve_name"],
            int(data["rx"], 16),
            int(data["ry"], 16),
            data["ciphertext"],
            data["tag"],
            int(data["timestamp"]),
            data["recipient_fingerprint"],
            data.get("salt", ""),
            data.get("nonce", ""),
            data.get("aad", ""),
        )


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA512: Extract bằng HMAC-SHA512, Expand bằng HMAC-SHA512."""
    if length <= 0:
        raise ValueError("độ dài khóa HKDF phải lớn hơn 0")
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha512).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def _shared_secret_bytes(curve: Curve, shared: Point) -> bytes:
    if shared.is_infinity:
        raise ValueError("điểm shared secret không hợp lệ")
    assert shared.x is not None and shared.y is not None
    size = (curve.p.bit_length() + 7) // 8
    return int_to_bytes(shared.x, size) + int_to_bytes(shared.y, size)


def _hkdf_info(curve_name: str) -> bytes:
    return f"SecureNote-ECC|ECIES|{curve_name}|v1".encode("utf-8")


def _aad_bytes(
    *,
    curve_name: str,
    recipient_fingerprint: str,
    timestamp: int,
    rx: int,
    ry: int,
) -> bytes:
    return (
        f"app={APP_VERSION}|algorithm={ALGORITHM}|curve={curve_name}|"
        f"recipient={recipient_fingerprint}|timestamp={timestamp}|rx={rx:x}|ry={ry:x}"
    ).encode("utf-8")


def encrypt(curve: Curve, recipient_public_key: Point, plaintext: bytes, trace: TraceLogger | None = None) -> ECIESPayload:
    curve.validate_point(recipient_public_key)
    recipient_fp = fingerprint(recipient_public_key, curve)
    k = secrets.randbelow(curve.n - 1) + 1
    r_point = curve.scalar_mult(k, curve.g, trace)
    shared = curve.scalar_mult(k, recipient_public_key, trace)
    if r_point.is_infinity or shared.is_infinity:
        raise ValueError("kết quả khóa tạm thời ECIES không hợp lệ")
    assert r_point.x is not None and r_point.y is not None

    salt = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    timestamp = int(time.time())
    aad = _aad_bytes(
        curve_name=curve.name,
        recipient_fingerprint=recipient_fp,
        timestamp=timestamp,
        rx=r_point.x,
        ry=r_point.y,
    )
    ikm = _shared_secret_bytes(curve, shared)
    aes_key = hkdf_sha512(ikm, salt, _hkdf_info(curve.name), 32)
    encrypted = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    ciphertext, tag = encrypted[:-AES_GCM_TAG_SIZE], encrypted[-AES_GCM_TAG_SIZE:]

    payload = ECIESPayload(
        ALGORITHM,
        curve.name,
        r_point.x,
        r_point.y,
        b64e(ciphertext),
        b64e(tag),
        timestamp,
        recipient_fp,
        b64e(salt),
        b64e(nonce),
        b64e(aad),
    )
    if trace:
        trace.add(f"Mã hóa ECIES/ECDH + HKDF-SHA512 + AES-256-GCM: k={k}")
        trace.add(f"R=kG={r_point.short()}")
        trace.add(f"S=kQ={shared.short()}")
        trace.add(f"HKDF info={_hkdf_info(curve.name).decode('utf-8')}")
        trace.add(f"xem trước AES key={aes_key.hex()[:24]}...")
        trace.add(f"AES-GCM nonce={payload.nonce}")
        trace.add(f"AAD={aad.decode('utf-8')}")
        trace.add(f"tag xác thực AES-GCM={payload.tag}")
    return payload


def decrypt(curve: Curve, private_key: int, payload: ECIESPayload, trace: TraceLogger | None = None) -> bytes:
    r_point = payload.ephemeral_point()
    curve.validate_point(r_point)
    shared = curve.scalar_mult(private_key, r_point, trace)
    ikm = _shared_secret_bytes(curve, shared)
    salt = b64d(payload.salt)
    nonce = b64d(payload.nonce)
    aad = b64d(payload.aad)
    ciphertext = b64d(payload.ciphertext)
    tag = b64d(payload.tag)
    aes_key = hkdf_sha512(ikm, salt, _hkdf_info(payload.curve_name), 32)
    if trace:
        trace.add(f"Giải mã ECIES/ECDH + HKDF-SHA512 + AES-256-GCM: R={r_point.short()}")
        trace.add(f"S=dR={shared.short()}")
        trace.add(f"HKDF info={_hkdf_info(payload.curve_name).decode('utf-8')}")
        trace.add(f"xem trước AES key={aes_key.hex()[:24]}...")
        trace.add(f"AAD={aad.decode('utf-8', errors='replace')}")
    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag as exc:
        raise ValueError("Phát hiện dữ liệu đã bị chỉnh sửa hoặc dùng sai khóa giải mã.") from exc

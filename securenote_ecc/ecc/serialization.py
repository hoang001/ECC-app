from __future__ import annotations

import base64
import hashlib
import json

from .curve import Curve
from .point import Point


def int_to_bytes(value: int, length: int | None = None) -> bytes:
    if length is None:
        length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big")


def bytes_to_int(value: bytes) -> int:
    return int.from_bytes(value, "big")


def field_size(curve: Curve) -> int:
    return (curve.p.bit_length() + 7) // 8


def point_to_bytes(point: Point, curve: Curve) -> bytes:
    if point.is_infinity:
        raise ValueError("không thể serialize điểm vô cực")
    assert point.x is not None and point.y is not None
    size = field_size(curve)
    return b"\x04" + int_to_bytes(point.x, size) + int_to_bytes(point.y, size)


def point_from_hex(x_hex: str, y_hex: str) -> Point:
    return Point(int(x_hex, 16), int(y_hex, 16))


def fingerprint(point: Point, curve: Curve, length: int = 16) -> str:
    digest = hashlib.sha256(point_to_bytes(point, curve)).hexdigest()
    return digest[:length]


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def canonical_json(data: dict) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))

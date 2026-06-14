from __future__ import annotations

import secrets
from dataclasses import dataclass

from .curve import Curve
from .point import Point
from .serialization import fingerprint
from .trace import TraceLogger


@dataclass(frozen=True)
class KeyPair:
    private_key: int
    public_key: Point
    fingerprint: str

    def export_demo_json(self) -> dict:
        return {
            "warning": "Xuất khóa chỉ dành cho demo giáo dục. Không lưu private key trong môi trường production theo cách này.",
            "private_key_hex": hex(self.private_key),
            "public_key_x_hex": hex(self.public_key.x or 0),
            "public_key_y_hex": hex(self.public_key.y or 0),
            "fingerprint": self.fingerprint,
        }


def generate_keypair(curve: Curve, trace: TraceLogger | None = None) -> KeyPair:
    curve.validate()
    d = secrets.randbelow(curve.n - 1) + 1
    q = curve.scalar_mult(d, curve.g, trace)
    curve.validate_point(q)
    fp = fingerprint(q, curve)
    if trace:
        trace.add(f"sinh cặp khóa: d={hex(d)}, Q={q.short()}, dấu vân tay={fp}")
    return KeyPair(d, q, fp)


def keypair_from_private(curve: Curve, private_key: int, trace: TraceLogger | None = None) -> KeyPair:
    if not 1 <= private_key < curve.n:
        raise ValueError("private key phải thỏa mãn 1 <= d < n")
    q = curve.scalar_mult(private_key, curve.g, trace)
    curve.validate_point(q)
    return KeyPair(private_key, q, fingerprint(q, curve))

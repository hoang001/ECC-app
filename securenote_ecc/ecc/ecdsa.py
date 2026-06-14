from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from .curve import Curve
from .keygen import KeyPair
from .math_utils import modular_inverse
from .point import Point
from .trace import TraceLogger


@dataclass(frozen=True)
class Signature:
    r: int
    s: int

    def to_dict(self) -> dict:
        return {"r": hex(self.r), "s": hex(self.s)}

    @classmethod
    def from_dict(cls, data: dict) -> "Signature":
        return cls(int(data["r"], 16), int(data["s"], 16))


def _hash_message(message: bytes, n: int) -> int:
    return int.from_bytes(hashlib.sha512(message).digest(), "big") % n


def sign(curve: Curve, keypair: KeyPair, message: bytes, trace: TraceLogger | None = None) -> Signature:
    if not 1 <= keypair.private_key < curve.n:
        raise ValueError("private key phải thỏa mãn 1 <= d < n")
    curve.validate_point(keypair.public_key)
    z = _hash_message(message, curve.n)
    if trace:
        trace.add(f"Ký số ECDSA: z = SHA-512(message) mod n = {z}")
    while True:
        k = secrets.randbelow(curve.n - 1) + 1
        r_point = curve.scalar_mult(k, curve.g, trace)
        if r_point.is_infinity:
            continue
        assert r_point.x is not None
        r = r_point.x % curve.n
        if r == 0:
            continue
        try:
            k_inv = modular_inverse(k, curve.n, trace)
        except ValueError:
            if trace:
                trace.add("nonce k của ECDSA không có nghịch đảo modulo n; sinh lại k")
            continue
        s = (k_inv * (z + keypair.private_key * r)) % curve.n
        if s == 0:
            continue
        if trace:
            trace.add(f"nonce k của ECDSA = {k}")
            trace.add(f"R=kG={r_point.short()}, r=R.x mod n={r}")
            trace.add(f"s=k^-1*(z+d*r) mod n={s}")
        return Signature(r, s)


def verify(curve: Curve, public_key: Point, message: bytes, signature: Signature, trace: TraceLogger | None = None) -> bool:
    try:
        curve.validate_point(public_key)
    except ValueError:
        return False
    r, s = signature.r, signature.s
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        if trace:
            trace.add("Xác minh ECDSA thất bại: r hoặc s nằm ngoài [1, n-1]")
        return False
    z = _hash_message(message, curve.n)
    try:
        w = modular_inverse(s, curve.n, trace)
    except ValueError:
        return False
    u1 = (z * w) % curve.n
    u2 = (r * w) % curve.n
    x = curve.point_add(curve.scalar_mult(u1, curve.g, trace), curve.scalar_mult(u2, public_key, trace), trace)
    valid = (not x.is_infinity) and (x.x % curve.n == r if x.x is not None else False)
    if trace:
        trace.add(f"Xác minh ECDSA: z={z}, w=s^-1 mod n={w}")
        trace.add(f"u1=z*w mod n={u1}, u2=r*w mod n={u2}")
        trace.add(f"X=u1G+u2Q={x.short()}, hợp lệ={valid}")
    return valid

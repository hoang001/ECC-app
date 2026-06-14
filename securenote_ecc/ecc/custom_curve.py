from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .point import Point
from .prime_utils import generate_prime, is_probable_prime


@dataclass(frozen=True)
class CustomCurveParams:
    name: str
    p: int
    a: int
    b: int
    g: Point
    n: int | None = None
    h: int | None = None
    purpose: str = "educational"
    warning: str = (
        "Curve order is not proven; use BrainpoolP512r1 for the main secure workflow "
        "unless point counting has been performed."
    )


def curve_discriminant(p: int, a: int, b: int) -> int:
    return (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p


def generate_curve_params_from_prime(p: int) -> tuple[int, int, int]:
    if p <= 3:
        raise ValueError("p phải là số nguyên tố lớn hơn 3")
    while True:
        a = secrets.randbelow(p)
        b = secrets.randbelow(p)
        discriminant = curve_discriminant(p, a, b)
        if discriminant != 0:
            return p, a, b


def generate_curve_params_record_from_prime(p: int) -> dict[str, int]:
    _, a, b = generate_curve_params_from_prime(p)
    return {"a": a, "b": b, "discriminant": curve_discriminant(p, a, b)}


def legendre_symbol(x: int, p: int) -> int:
    value = pow(x % p, (p - 1) // 2, p)
    if value == p - 1:
        return -1
    return value


def modular_sqrt_tonelli_shanks(n: int, p: int) -> int | None:
    n %= p
    if n == 0:
        return 0
    if p == 2:
        return n
    if legendre_symbol(n, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)

    q = p - 1
    s = 0
    while q % 2 == 0:
        s += 1
        q //= 2

    z = 2
    while legendre_symbol(z, p) != -1:
        z += 1

    m = s
    c = pow(z, q, p)
    t = pow(n, q, p)
    r = pow(n, (q + 1) // 2, p)

    while t != 1:
        i = 1
        temp = pow(t, 2, p)
        while temp != 1:
            temp = pow(temp, 2, p)
            i += 1
            if i >= m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = pow(b, 2, p)
        t = (t * c) % p
        r = (r * b) % p
    return r


def is_on_curve(point: Point, p: int, a: int, b: int) -> bool:
    if point.is_infinity:
        return True
    assert point.x is not None and point.y is not None
    return pow(point.y, 2, p) == (pow(point.x, 3, p) + a * point.x + b) % p


def is_point_on_curve(point: Point, curve: dict[str, Any]) -> bool:
    return is_on_curve(point, int(str(curve["p"]), 0), int(str(curve["a"]), 0), int(str(curve["b"]), 0))


def find_point_on_curve(p: int, a: int, b: int, max_attempts: int = 10000) -> Point:
    for _ in range(max_attempts):
        x = secrets.randbelow(p)
        rhs = (pow(x, 3, p) + a * x + b) % p
        y = modular_sqrt_tonelli_shanks(rhs, p)
        if y is not None:
            point = Point(x, y)
            if is_on_curve(point, p, a, b):
                return point
    raise ValueError("Không tìm được điểm G trên curve trong số lần thử cho phép.")


def generate_custom_curve(bits: int = 512) -> CustomCurveParams:
    p = generate_prime(bits)
    _, a, b = generate_curve_params_from_prime(p)
    g = find_point_on_curve(p, a, b)
    return CustomCurveParams(
        name=f"generated_p{bits}_educational_curve",
        p=p,
        a=a,
        b=b,
        g=g,
    )


def generate_custom_curve_from_prime(p: int, name: str | None = None) -> CustomCurveParams:
    _, a, b = generate_curve_params_from_prime(p)
    g = find_point_on_curve(p, a, b)
    return CustomCurveParams(
        name=name or f"generated_p{p.bit_length()}_educational_curve",
        p=p,
        a=a,
        b=b,
        g=g,
    )


def generate_custom_curve_from_saved_prime(prime_record: dict[str, Any]) -> dict[str, Any]:
    p = int(str(prime_record["p"]), 0)
    if not is_probable_prime(p):
        raise ValueError("Saved p does not pass Miller-Rabin probable-prime validation.")
    _, a, b = generate_curve_params_from_prime(p)
    g = find_point_on_curve(p, a, b)
    assert g.x is not None and g.y is not None
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    source_prime_id = str(prime_record.get("prime_id", "unknown_prime"))
    return {
        "curve_id": f"custom_curve_{stamp}_{secrets.token_hex(3)}",
        "curve_name": "Generated Prime ECC Demo Curve",
        "source_prime_id": source_prime_id,
        "p": hex(p),
        "a": hex(a),
        "b": hex(b),
        "gx": hex(g.x),
        "gy": hex(g.y),
        "n": None,
        "h": None,
        "has_order": False,
        "usable_for_ecdh_demo": True,
        "usable_for_ecdsa": False,
        "usable_for_secure_workflow": False,
        "purpose": "educational_ecies_demo",
        "warning": "Order n is not computed. This curve is for educational ECIES/ECDH demo only.",
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "discriminant": hex(curve_discriminant(p, a, b)),
    }

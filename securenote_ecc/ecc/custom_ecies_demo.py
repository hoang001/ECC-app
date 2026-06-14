from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .ecies import AES_GCM_TAG_SIZE, hkdf_sha512
from .math_utils import modular_inverse
from .point import Point
from .serialization import b64d, b64e, int_to_bytes


ALGORITHM = "CustomECIES-Demo-ECDH-HKDF-SHA512-AES-256-GCM"
WARNING = "Educational demo only because curve order n is unknown."


@dataclass(frozen=True)
class CustomDemoCurve:
    curve_id: str
    curve_name: str
    source_prime_id: str
    p: int
    a: int
    b: int
    g: Point
    n: int | None = None
    has_order: bool = False
    warning: str = WARNING

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "CustomDemoCurve":
        return cls(
            curve_id=str(record["curve_id"]),
            curve_name=str(record.get("curve_name", "Generated Prime ECC Demo Curve")),
            source_prime_id=str(record.get("source_prime_id") or record.get("p_ref") or ""),
            p=int(str(record["p"]), 0),
            a=int(str(record["a"]), 0),
            b=int(str(record["b"]), 0),
            g=Point(int(str(record["gx"]), 0), int(str(record["gy"]), 0)),
            n=int(str(record["n"]), 0) if record.get("n") else None,
            has_order=bool(record.get("has_order", False)),
            warning=str(record.get("warning", WARNING)),
        )

    def is_on_curve(self, point: Point) -> bool:
        if point.is_infinity:
            return True
        assert point.x is not None and point.y is not None
        return pow(point.y, 2, self.p) == (pow(point.x, 3, self.p) + self.a * point.x + self.b) % self.p

    def validate_point(self, point: Point) -> None:
        if point.is_infinity:
            raise ValueError("Point at infinity is not valid for custom ECIES demo.")
        if not self.is_on_curve(point):
            raise ValueError("Point is not on the selected custom curve.")

    def point_double(self, point: Point) -> Point:
        if point.is_infinity:
            return point
        self.validate_point(point)
        assert point.x is not None and point.y is not None
        if point.y % self.p == 0:
            return Point.infinity()
        lam = ((3 * point.x * point.x + self.a) * modular_inverse((2 * point.y) % self.p, self.p)) % self.p
        x3 = (lam * lam - 2 * point.x) % self.p
        y3 = (lam * (point.x - x3) - point.y) % self.p
        return Point(x3, y3)

    def point_add(self, left: Point, right: Point) -> Point:
        if left.is_infinity:
            if not right.is_infinity:
                self.validate_point(right)
            return right
        if right.is_infinity:
            self.validate_point(left)
            return left
        self.validate_point(left)
        self.validate_point(right)
        assert left.x is not None and left.y is not None
        assert right.x is not None and right.y is not None
        if left.x == right.x and (left.y + right.y) % self.p == 0:
            return Point.infinity()
        if left == right:
            return self.point_double(left)
        lam = ((right.y - left.y) * modular_inverse((right.x - left.x) % self.p, self.p)) % self.p
        x3 = (lam * lam - left.x - right.x) % self.p
        y3 = (lam * (left.x - x3) - left.y) % self.p
        return Point(x3, y3)

    def scalar_mult(self, scalar: int, point: Point) -> Point:
        if scalar == 0 or point.is_infinity:
            return Point.infinity()
        if scalar < 0:
            return self.scalar_mult(-scalar, Point(point.x, (-point.y) % self.p) if not point.is_infinity else point)
        self.validate_point(point)
        result = Point.infinity()
        addend = point
        k = scalar
        while k:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_double(addend)
            k >>= 1
        return result


def generate_demo_private_scalar(curve: CustomDemoCurve) -> int:
    if curve.n:
        return secrets.randbelow(curve.n - 1) + 1
    return secrets.randbelow(curve.p - 3) + 2


def encode_int_fixed(x: int, p: int) -> bytes:
    length = (p.bit_length() + 7) // 8
    return x.to_bytes(length, "big")


def encode_point_material(point: Point, p: int) -> bytes:
    if point.is_infinity:
        raise ValueError("Point at infinity cannot be used as ECDH key material.")
    assert point.x is not None and point.y is not None
    return encode_int_fixed(point.x, p) + encode_int_fixed(point.y, p)


def custom_keygen_demo(curve: CustomDemoCurve) -> dict[str, Any]:
    for _ in range(50):
        private_key = generate_demo_private_scalar(curve)
        public_key = curve.scalar_mult(private_key, curve.g)
        if not public_key.is_infinity and curve.is_on_curve(public_key):
            return {"private_key": private_key, "public_key": public_key, "warning": curve.warning}
    raise ValueError("Could not generate a non-infinity demo public key for this custom curve.")


def _shared_secret_bytes(curve: CustomDemoCurve, shared: Point) -> bytes:
    if shared.is_infinity:
        raise ValueError("Invalid shared secret: point at infinity.")
    return encode_point_material(shared, curve.p)


def _hkdf_info(curve: CustomDemoCurve) -> bytes:
    return f"SecureNote-ECC|CustomECIESDemo|{curve.curve_id}|v1".encode("utf-8")


def custom_ecies_encrypt_demo(
    curve: CustomDemoCurve,
    recipient_public_key: Point,
    plaintext: bytes | str,
    aad: bytes = b"",
) -> dict[str, Any]:
    curve.validate_point(recipient_public_key)
    for _ in range(50):
        k = generate_demo_private_scalar(curve)
        r_point = curve.scalar_mult(k, curve.g)
        shared = curve.scalar_mult(k, recipient_public_key)
        if not r_point.is_infinity and not shared.is_infinity:
            break
    else:
        raise ValueError("Could not derive a valid non-infinity shared secret.")

    assert r_point.x is not None and r_point.y is not None
    salt = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    aad_bound = aad or f"curve_id={curve.curve_id}|source_prime_id={curve.source_prime_id}".encode("utf-8")
    aes_key = hkdf_sha512(_shared_secret_bytes(curve, shared), salt, _hkdf_info(curve), 32)
    plaintext_bytes = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    encrypted = AESGCM(aes_key).encrypt(nonce, plaintext_bytes, aad_bound)
    ciphertext, tag = encrypted[:-AES_GCM_TAG_SIZE], encrypted[-AES_GCM_TAG_SIZE:]
    return {
        "algorithm": ALGORITHM,
        "curve_id": curve.curve_id,
        "source_prime_id": curve.source_prime_id,
        "rx": hex(r_point.x),
        "ry": hex(r_point.y),
        "salt": b64e(salt),
        "nonce": b64e(nonce),
        "aad": b64e(aad_bound),
        "ciphertext": b64e(ciphertext),
        "tag": b64e(tag),
        "warning": curve.warning,
    }


def custom_ecies_decrypt_demo(curve: CustomDemoCurve, recipient_private_key: int, payload: dict[str, Any]) -> bytes:
    r_point = Point(int(str(payload["rx"]), 0), int(str(payload["ry"]), 0))
    curve.validate_point(r_point)
    shared = curve.scalar_mult(recipient_private_key, r_point)
    aes_key = hkdf_sha512(_shared_secret_bytes(curve, shared), b64d(payload["salt"]), _hkdf_info(curve), 32)
    try:
        return AESGCM(aes_key).decrypt(
            b64d(payload["nonce"]),
            b64d(payload["ciphertext"]) + b64d(payload["tag"]),
            b64d(payload["aad"]),
        )
    except InvalidTag as exc:
        raise ValueError("Custom ECIES demo decrypt failed: tag invalid or private key is wrong.") from exc


def assert_custom_curve_allows_ecdsa(curve: CustomDemoCurve) -> None:
    if not curve.has_order or curve.n is None:
        raise ValueError(
            "Custom curve chua co order n nen khong dung cho ECDSA. "
            "Hay dung BrainpoolP512r1 hoac curve da tinh n bang SageMath."
        )


def custom_ecies_roundtrip_demo(curve: CustomDemoCurve, plaintext: str) -> dict[str, Any]:
    keypair = custom_keygen_demo(curve)
    payload = custom_ecies_encrypt_demo(curve, keypair["public_key"], plaintext)
    decrypted = custom_ecies_decrypt_demo(curve, int(keypair["private_key"]), payload).decode("utf-8")
    public_key = keypair["public_key"]
    return {
        "recipient_public_key": {"x": hex(public_key.x or 0), "y": hex(public_key.y or 0)},
        "payload": payload,
        "decrypted_text": decrypted,
        "success": decrypted == plaintext,
    }

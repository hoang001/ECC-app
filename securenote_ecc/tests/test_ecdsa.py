from ecc import ecdsa
from ecc.keygen import generate_keypair
from ecc.ecdsa import Signature
from ecc.point import Point
from ecc.presets import brainpool_p512r1, teaching_curve
from ecc.ecdsa import _hash_message


def test_ecdsa_brainpool_valid_signature_verifies():
    curve = brainpool_p512r1()
    keypair = generate_keypair(curve)
    message = b"secure note package"
    signature = ecdsa.sign(curve, keypair, message)
    assert ecdsa.verify(curve, keypair.public_key, message, signature)


def test_ecdsa_tampered_message_fails():
    curve = brainpool_p512r1()
    keypair = generate_keypair(curve)
    signature = ecdsa.sign(curve, keypair, b"original")
    assert not ecdsa.verify(curve, keypair.public_key, b"modified", signature)


def test_ecdsa_rejects_out_of_range_signature_values():
    curve = teaching_curve()
    keypair = generate_keypair(curve)
    message = b"secure note package"
    assert not ecdsa.verify(curve, keypair.public_key, message, Signature(0, 1))
    assert not ecdsa.verify(curve, keypair.public_key, message, Signature(1, 0))
    assert not ecdsa.verify(curve, keypair.public_key, message, Signature(curve.n, 1))
    assert not ecdsa.verify(curve, keypair.public_key, message, Signature(1, curve.n))


def test_ecdsa_rejects_invalid_public_key():
    curve = teaching_curve()
    assert not ecdsa.verify(curve, Point(0, 0), b"message", Signature(1, 1))


def test_ecdsa_rejects_when_computed_x_is_infinity():
    curve = teaching_curve()
    # With z=0, r=1, s=1, u1=0 and u2=1. Choosing Q=-G makes X=O.
    message = next(
        f"candidate-{i}".encode("ascii")
        for i in range(1000)
        if _hash_message(f"candidate-{i}".encode("ascii"), curve.n) == 0
    )
    inverse_g = curve.point_neg(curve.g)
    signature = Signature(1, 1)
    assert not ecdsa.verify(curve, inverse_g, message, signature)

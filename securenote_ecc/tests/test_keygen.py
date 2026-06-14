from ecc.keygen import generate_keypair
from ecc.presets import brainpool_p512r1, teaching_curve


def test_key_generation_public_key_lies_on_curve():
    curve = teaching_curve()
    keypair = generate_keypair(curve)
    assert 1 <= keypair.private_key < curve.n
    assert curve.is_on_curve(keypair.public_key)


def test_keygen_brainpool():
    curve = brainpool_p512r1()
    keypair = generate_keypair(curve)
    assert 1 <= keypair.private_key < curve.n
    assert curve.is_on_curve(keypair.public_key)

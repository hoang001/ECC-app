import pytest

from ecc import ecies
from ecc.keygen import generate_keypair
from ecc.presets import brainpool_p512r1, teaching_curve


def test_ecies_encrypt_decrypt_round_trip():
    curve = brainpool_p512r1()
    recipient = generate_keypair(curve)
    message = b"encrypted classroom note with AES-256-GCM"
    payload = ecies.encrypt(curve, recipient.public_key, message)
    assert payload.algorithm == "ECIES-ECDH-HKDF-SHA512-AES-256-GCM"
    assert payload.salt
    assert payload.nonce
    assert payload.aad
    assert ecies.decrypt(curve, recipient.private_key, payload) == message


def test_ecies_tamper_ciphertext():
    curve = brainpool_p512r1()
    recipient = generate_keypair(curve)
    payload = ecies.encrypt(curve, recipient.public_key, b"secret")
    first = "A" if payload.ciphertext[0] != "A" else "B"
    tampered = ecies.ECIESPayload(
        payload.algorithm,
        payload.curve_name,
        payload.rx,
        payload.ry,
        first + payload.ciphertext[1:],
        payload.tag,
        payload.timestamp,
        payload.recipient_fingerprint,
        payload.salt,
        payload.nonce,
        payload.aad,
    )
    with pytest.raises(ValueError, match="Phát hiện dữ liệu"):
        ecies.decrypt(curve, recipient.private_key, tampered)


def test_ecies_tamper_tag():
    curve = brainpool_p512r1()
    recipient = generate_keypair(curve)
    payload = ecies.encrypt(curve, recipient.public_key, b"secret")
    first = "A" if payload.tag[0] != "A" else "B"
    tampered = ecies.ECIESPayload(
        payload.algorithm,
        payload.curve_name,
        payload.rx,
        payload.ry,
        payload.ciphertext,
        first + payload.tag[1:],
        payload.timestamp,
        payload.recipient_fingerprint,
        payload.salt,
        payload.nonce,
        payload.aad,
    )
    with pytest.raises(ValueError, match="Phát hiện dữ liệu"):
        ecies.decrypt(curve, recipient.private_key, tampered)


def test_ecies_wrong_private_key():
    curve = brainpool_p512r1()
    recipient = generate_keypair(curve)
    wrong_recipient = generate_keypair(curve)
    payload = ecies.encrypt(curve, recipient.public_key, b"secret")
    with pytest.raises(ValueError, match="Phát hiện dữ liệu"):
        ecies.decrypt(curve, wrong_recipient.private_key, payload)

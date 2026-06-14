from __future__ import annotations

import pytest

from ecc.custom_curve import curve_discriminant, generate_custom_curve_from_saved_prime, is_on_curve
from ecc.custom_ecies_demo import (
    CustomDemoCurve,
    assert_custom_curve_allows_ecdsa,
    custom_ecies_decrypt_demo,
    custom_ecies_encrypt_demo,
    custom_keygen_demo,
)
from ecc.prime_utils import generate_prime
from ecc.point import Point
from storage.prime_storage import PrimeStorage


def _prime_record(bits: int = 128) -> dict:
    p = generate_prime(bits, rounds=12)
    return {
        "prime_id": f"p{bits}_test",
        "source": "test",
        "bits": bits,
        "p": hex(p),
        "test": "Miller-Rabin",
        "rounds": 12,
        "created_at": "2026-06-06T00:00:00",
    }


def test_generate_custom_curve_from_saved_prime_small():
    record = generate_custom_curve_from_saved_prime(_prime_record())
    p = int(record["p"], 0)
    a = int(record["a"], 0)
    b = int(record["b"], 0)
    g = Point(int(record["gx"], 0), int(record["gy"], 0))

    assert curve_discriminant(p, a, b) != 0
    assert is_on_curve(g, p, a, b)


def test_custom_curve_record_schema():
    record = generate_custom_curve_from_saved_prime(_prime_record())

    for key in ["curve_id", "p", "a", "b", "gx", "gy", "source_prime_id", "has_order"]:
        assert key in record
    assert record["has_order"] is False
    assert record["usable_for_ecdh_demo"] is True
    assert record["usable_for_ecdsa"] is False


def test_custom_ecies_demo_roundtrip_small_curve():
    curve = CustomDemoCurve.from_record(generate_custom_curve_from_saved_prime(_prime_record()))
    keypair = custom_keygen_demo(curve)
    message = b"custom curve demo plaintext"

    payload = custom_ecies_encrypt_demo(curve, keypair["public_key"], message)
    plaintext = custom_ecies_decrypt_demo(curve, keypair["private_key"], payload)

    assert plaintext == message


def test_custom_ecies_demo_tamper_fail():
    curve = CustomDemoCurve.from_record(generate_custom_curve_from_saved_prime(_prime_record()))
    keypair = custom_keygen_demo(curve)
    payload = custom_ecies_encrypt_demo(curve, keypair["public_key"], b"secret")
    payload["tag"] = "A" + payload["tag"][1:]

    with pytest.raises(ValueError):
        custom_ecies_decrypt_demo(curve, keypair["private_key"], payload)


def test_custom_ecies_wrong_private_key_fail():
    curve = CustomDemoCurve.from_record(generate_custom_curve_from_saved_prime(_prime_record()))
    keypair = custom_keygen_demo(curve)
    other = custom_keygen_demo(curve)
    payload = custom_ecies_encrypt_demo(curve, keypair["public_key"], b"secret")

    with pytest.raises(ValueError):
        custom_ecies_decrypt_demo(curve, other["private_key"], payload)


def test_custom_curve_without_n_not_allowed_for_ecdsa():
    curve = CustomDemoCurve.from_record(generate_custom_curve_from_saved_prime(_prime_record()))

    with pytest.raises(ValueError):
        assert_custom_curve_allows_ecdsa(curve)


def test_custom_curve_storage_save_load(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    record = generate_custom_curve_from_saved_prime(_prime_record())

    store.save_custom_curve(record)
    loaded = store.get_custom_curve(record["curve_id"])

    assert loaded is not None
    assert loaded["curve_id"] == record["curve_id"]


def test_custom_curve_crypto_run_storage(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    run = {
        "run_id": "custom_ecies_run_test",
        "curve_id": "custom_curve_test",
        "source_prime_id": "p128_test",
        "p_bits": 128,
        "mode": "educational_ecies_demo",
        "has_order": False,
        "plaintext_length": 3,
        "ciphertext_length": 4,
        "decrypt_success": True,
        "created_at": "2026-06-06T00:00:00",
        "warning": "demo only",
    }

    store.save_custom_curve_crypto_run(run)

    assert store.load_custom_curve_crypto_runs() == [run]


def test_workspace_rejects_custom_curve_without_order(tmp_path):
    from storage.json_store import JsonStore

    store = JsonStore(tmp_path / "data")
    record = generate_custom_curve_from_saved_prime(_prime_record())

    workspace = store.create_workspace("Custom demo", "demo", "alice", custom_curve=record)

    assert workspace["curve_mode"] == "custom_generated"
    assert workspace["crypto_enabled"] is False

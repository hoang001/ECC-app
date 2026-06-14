from __future__ import annotations

import os

import pytest

from ecc.custom_curve import (
    CustomCurveParams,
    curve_discriminant,
    find_point_on_curve,
    generate_curve_params_from_prime,
    is_on_curve,
)
from ecc.prime_utils import generate_largest_prime_attempt, generate_prime, generate_prime_with_trace, is_probable_prime, random_odd_integer
from storage.json_store import JsonStore


def test_random_odd_integer_has_requested_bit_length():
    candidate = random_odd_integer(512)

    assert candidate.bit_length() == 512
    assert candidate % 2 == 1


def test_miller_rabin_accepts_known_primes():
    for value in [2, 3, 5, 17, 65537]:
        assert is_probable_prime(value, rounds=12)


def test_miller_rabin_rejects_known_composites():
    for value in [1, 4, 9, 15, 21]:
        assert not is_probable_prime(value, rounds=12)


def test_miller_rabin_rejects_carmichael_numbers():
    for value in [561, 1105, 1729, 2465, 2821, 6601]:
        assert not is_probable_prime(value, rounds=12)


def test_generate_prime_128_bit_for_fast_regression():
    p = generate_prime(128, rounds=16)

    assert p.bit_length() == 128
    assert is_probable_prime(p, rounds=16)


def test_generate_prime_with_trace_returns_metadata():
    result = generate_prime_with_trace(64, rounds=12)

    assert result.p.bit_length() == 64
    assert result.candidate_count >= 1
    assert result.generation_time_ms >= 0
    assert result.to_dict()["is_probable_prime"] is True


def test_generate_largest_prime_attempt_small():
    result = generate_largest_prime_attempt(
        start_bits=64,
        max_bits=128,
        step_bits=64,
        rounds=12,
        time_limit_seconds=10,
    )

    assert result["best_prime"] is not None
    assert result["best_bits"] >= 64
    assert 64 in result["attempted_bits"]
    assert result["candidate_count"] >= 1


@pytest.mark.skipif(os.getenv("RUN_SLOW_TESTS") != "1", reason="512-bit prime generation is a slow optional regression")
def test_generate_prime_512_bit_optional():
    p = generate_prime(512, rounds=40)

    assert p.bit_length() == 512
    assert is_probable_prime(p, rounds=40)


def test_custom_curve_discriminant_and_point_generation():
    p = generate_prime(64, rounds=12)
    _, a, b = generate_curve_params_from_prime(p)
    point = find_point_on_curve(p, a, b)

    assert curve_discriminant(p, a, b) != 0
    assert is_on_curve(point, p, a, b)


def test_generated_prime_saved_json(tmp_path):
    store = JsonStore(tmp_path / "data")

    record = store.save_generated_prime_record(65537, bits=17, rounds=12)
    saved = store.load_generated_primes()

    assert record["prime_id"] == "p17_001"
    assert saved[0]["p"] == hex(65537)
    assert saved[0]["test"] == "Miller-Rabin"
    assert saved[0]["source"] == "prime_generation"
    assert "candidate_count" in saved[0]


def test_custom_curve_saved_json(tmp_path):
    store = JsonStore(tmp_path / "data")
    p = 65537
    _, a, b = generate_curve_params_from_prime(p)
    point = find_point_on_curve(p, a, b)
    params = CustomCurveParams(name="test_custom_curve", p=p, a=a, b=b, g=point)

    record = store.save_custom_curve_record(params, p_ref="p17_001")
    saved = store.load_custom_curves()

    assert record["curve_id"] == "custom_curve_001"
    assert record["n"] is None
    assert record["purpose"] == "educational"
    assert saved[0]["p_ref"] == "p17_001"


def test_workspace_can_reference_educational_custom_curve(tmp_path):
    store = JsonStore(tmp_path / "data")
    p = 65537
    _, a, b = generate_curve_params_from_prime(p)
    point = find_point_on_curve(p, a, b)
    custom = store.save_custom_curve_record(CustomCurveParams("test_custom_curve", p, a, b, point))

    workspace = store.create_workspace(
        "Custom demo",
        "workspace giao duc",
        "alice",
        custom_curve=custom,
    )

    assert workspace["curve_mode"] == "custom_generated"
    assert workspace["crypto_enabled"] is False
    assert workspace["p_bit_length"] == 17
    assert workspace["curve_snapshot"]["n"] is None

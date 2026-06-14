from __future__ import annotations

import time

from ecc.prime_utils import (
    generate_largest_prime_with_time_limit,
    generate_prime_with_deadline,
    is_probable_prime,
)


def test_generate_prime_with_deadline_success_small():
    result = generate_prime_with_deadline(bits=64, rounds=12, deadline_monotonic=time.monotonic() + 5)

    assert result is not None
    assert result.bit_length == 64
    assert result.candidate_count >= 1
    assert is_probable_prime(result.p, rounds=12)


def test_generate_prime_with_deadline_timeout():
    result = generate_prime_with_deadline(bits=64, rounds=12, deadline_monotonic=time.monotonic() - 1)

    assert result is None


def test_generate_largest_prime_with_time_limit_small():
    result = generate_largest_prime_with_time_limit(
        start_bits=64,
        max_bits=128,
        step_bits=64,
        rounds=12,
        time_limit_seconds=10,
    )

    assert result["best_prime"] is not None
    assert result["best_bits"] >= 64
    assert result["attempted_bits"]
    assert result["successes"]


def test_largest_prime_result_schema():
    result = generate_largest_prime_with_time_limit(
        start_bits=32,
        max_bits=32,
        step_bits=32,
        rounds=8,
        time_limit_seconds=5,
    )

    assert result["run_id"].startswith("prime_run_")
    assert "started_at" in result
    assert "finished_at" in result
    assert "best_bits" in result
    assert "attempted_bits" in result
    assert "successes" in result
    assert "stopped_reason" in result

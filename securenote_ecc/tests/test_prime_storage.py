from __future__ import annotations

from storage.prime_storage import PrimeStorage


def test_save_prime_generation_run(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    record = {
        "run_id": "prime_run_test",
        "started_at": "2026-06-04T15:30:00",
        "finished_at": "2026-06-04T15:31:00",
        "best_bits": 128,
    }

    store.save_prime_generation_run(record)
    saved = store.load_prime_generation_runs()

    assert saved == [record]


def test_save_generated_prime(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    record = {
        "prime_id": "p64_test",
        "source": "largest_prime_attempt",
        "bits": 64,
        "p": "0xffff",
        "test": "Miller-Rabin",
        "rounds": 12,
    }

    store.save_generated_prime(record)
    saved = store.load_generated_primes()

    assert saved == [record]


def test_get_largest_prime_record(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    store.save_generated_prime({"prime_id": "p64", "bits": 64, "p": "0x1"})
    store.save_generated_prime({"prime_id": "p128", "bits": 128, "p": "0x2"})

    largest = store.get_largest_prime_record()

    assert largest is not None
    assert largest["prime_id"] == "p128"


def test_no_duplicate_run_id(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    store.save_prime_generation_run({"run_id": "same", "best_bits": 64})
    store.save_prime_generation_run({"run_id": "same", "best_bits": 128})

    saved = store.load_prime_generation_runs()

    assert len(saved) == 1
    assert saved[0]["best_bits"] == 128


def test_json_corruption_safe_load(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    store.generated_primes_path.write_text("{not-json", encoding="utf-8")
    store.prime_generation_runs_path.write_text("", encoding="utf-8")

    assert store.load_generated_primes() == []
    assert store.load_prime_generation_runs() == []


def test_save_largest_prime_result_persists_primes_and_run(tmp_path):
    store = PrimeStorage(tmp_path / "data")
    result = {
        "run_id": "prime_run_demo",
        "started_at": "2026-06-04T15:30:00",
        "finished_at": "2026-06-04T15:31:00",
        "start_bits": 64,
        "max_bits": 128,
        "step_bits": 64,
        "rounds": 12,
        "time_limit_seconds": 10,
        "total_time_ms": 100,
        "best_prime_id": "p128_demo",
        "best_bits": 128,
        "attempted_bits": [64, 128],
        "successes": [
            {"prime_id": "p64_demo", "bits": 64, "p": "0x1"},
            {"prime_id": "p128_demo", "bits": 128, "p": "0x2"},
        ],
        "failures": [],
        "stopped_reason": "max_bits_reached",
    }

    run = store.save_largest_prime_result(result)

    assert run["success_prime_ids"] == ["p64_demo", "p128_demo"]
    assert len(store.load_generated_primes()) == 2
    assert store.load_prime_generation_runs()[0]["run_id"] == "prime_run_demo"

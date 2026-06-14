from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any


SMALL_PRIMES = (
    2,
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
    43,
    47,
)


@dataclass(frozen=True)
class PrimeGenerationResult:
    p: int
    attempts: int
    bits: int
    rounds: int
    trace: list[str]
    generation_time_ms: int = 0
    is_probable_prime_result: bool = True

    @property
    def candidate_count(self) -> int:
        return self.attempts

    @property
    def bit_length(self) -> int:
        return self.p.bit_length()

    def to_dict(self) -> dict[str, Any]:
        return {
            "p": self.p,
            "bits": self.bits,
            "rounds": self.rounds,
            "candidate_count": self.candidate_count,
            "generation_time_ms": self.generation_time_ms,
            "bit_length": self.bit_length,
            "is_probable_prime": self.is_probable_prime_result,
            "trace": list(self.trace),
        }


def random_odd_integer(bits: int) -> int:
    if bits < 2:
        raise ValueError("bits phai >= 2")
    candidate = secrets.randbits(bits)
    candidate |= 1 << (bits - 1)
    candidate |= 1
    return candidate


def decompose_n_minus_one(n: int) -> tuple[int, int]:
    if n < 3:
        raise ValueError("n phai >= 3")
    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2
    return s, d


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    if n in SMALL_PRIMES:
        return True
    if n % 2 == 0:
        return False
    if any(n % prime == 0 for prime in SMALL_PRIMES):
        return False

    s, d = decompose_n_minus_one(n)
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int = 512, rounds: int = 40) -> int:
    while True:
        candidate = random_odd_integer(bits)
        if candidate.bit_length() == bits and is_probable_prime(candidate, rounds):
            return candidate


def generate_prime_with_trace(bits: int = 512, rounds: int = 40) -> PrimeGenerationResult:
    started = time.monotonic()
    trace = [
        f"Bat dau sinh probable prime {bits}-bit.",
        f"Miller-Rabin rounds = {rounds}.",
        "Candidate duoc tao bang secrets.randbits, set bit cao nhat va bit thap nhat.",
    ]
    attempts = 0
    while True:
        attempts += 1
        candidate = random_odd_integer(bits)
        if attempts <= 5 or attempts % 25 == 0:
            trace.append(f"Candidate #{attempts}: bit_length={candidate.bit_length()}, odd={candidate % 2 == 1}")
        if candidate.bit_length() == bits and is_probable_prime(candidate, rounds):
            generation_time_ms = int((time.monotonic() - started) * 1000)
            trace.append(f"Candidate #{attempts} vuot qua Miller-Rabin {rounds} rounds.")
            trace.append("Ket qua: probable prime.")
            return PrimeGenerationResult(candidate, attempts, bits, rounds, trace, generation_time_ms, True)


def generate_prime_with_deadline(bits: int, rounds: int, deadline_monotonic: float) -> PrimeGenerationResult | None:
    started = time.monotonic()
    trace = [f"Thu sinh probable prime {bits}-bit.", f"Miller-Rabin rounds = {rounds}."]
    attempts = 0
    while time.monotonic() < deadline_monotonic:
        attempts += 1
        candidate = random_odd_integer(bits)
        if candidate.bit_length() == bits and is_probable_prime(candidate, rounds):
            generation_time_ms = int((time.monotonic() - started) * 1000)
            trace.append(f"Thanh cong sau {attempts} candidates.")
            return PrimeGenerationResult(candidate, attempts, bits, rounds, trace, generation_time_ms, True)
    return None


def _timestamp_id() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _timestamp_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def generate_largest_prime_with_time_limit(
    start_bits: int = 512,
    max_bits: int = 8192,
    step_bits: int = 512,
    rounds: int = 40,
    time_limit_seconds: int = 60,
) -> dict[str, Any]:
    if start_bits < 2:
        raise ValueError("start_bits phai >= 2")
    if max_bits < start_bits:
        raise ValueError("max_bits phai >= start_bits")
    if step_bits < 1:
        raise ValueError("step_bits phai >= 1")
    if rounds < 1:
        raise ValueError("rounds phai >= 1")
    if time_limit_seconds < 1:
        raise ValueError("time_limit_seconds phai >= 1")

    run_stamp = _timestamp_id()
    run_id = f"prime_run_{run_stamp}_{secrets.token_hex(3)}"
    started_at = _timestamp_iso()
    started = time.monotonic()
    deadline = started + time_limit_seconds
    best: PrimeGenerationResult | None = None
    best_prime_id: str | None = None
    attempted_bits: list[int] = []
    successes: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    stopped_reason = "max_bits_reached"

    bits = start_bits
    while bits <= max_bits:
        if time.monotonic() >= deadline:
            stopped_reason = "time_limit_reached" if best else "no_prime_found_before_timeout"
            break
        attempted_bits.append(bits)
        result = generate_prime_with_deadline(bits, rounds, deadline)
        if result is None:
            failures.append({"bits": bits, "reason": "time_limit_reached"})
            stopped_reason = "time_limit_reached" if best else "no_prime_found_before_timeout"
            break
        best = result
        prime_id = f"p{bits}_{run_stamp}_{len(successes) + 1:02d}"
        best_prime_id = prime_id
        successes.append(
            {
                "prime_id": prime_id,
                "source": "largest_prime_attempt",
                "run_id": run_id,
                "bits": bits,
                "bit_length": result.bit_length,
                "p": hex(result.p),
                "test": "Miller-Rabin",
                "rounds": rounds,
                "candidate_count": result.candidate_count,
                "generation_time_ms": result.generation_time_ms,
                "created_at": _timestamp_iso(),
            }
        )
        bits += step_bits

    total_time_ms = int((time.monotonic() - started) * 1000)
    finished_at = _timestamp_iso()
    return {
        "run_id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "start_bits": start_bits,
        "max_bits": max_bits,
        "step_bits": step_bits,
        "best_bits": best.bits if best else None,
        "best_prime": hex(best.p) if best else None,
        "best_prime_id": best_prime_id,
        "rounds": rounds,
        "attempted_bits": attempted_bits,
        "successes": successes,
        "failures": failures,
        "total_time_ms": total_time_ms,
        "time_limit_seconds": time_limit_seconds,
        "stopped_reason": stopped_reason,
        "candidate_count": sum(item["candidate_count"] for item in successes),
    }


def generate_largest_prime_attempt(
    start_bits: int = 512,
    max_bits: int = 4096,
    step_bits: int = 512,
    rounds: int = 40,
    time_limit_seconds: int = 60,
) -> dict[str, Any]:
    return generate_largest_prime_with_time_limit(start_bits, max_bits, step_bits, rounds, time_limit_seconds)

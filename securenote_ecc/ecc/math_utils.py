from __future__ import annotations

from .trace import TraceLogger


def modular_inverse(a: int, m: int, trace: TraceLogger | None = None) -> int:
    """Tính a^-1 mod m bằng thuật toán Euclid mở rộng."""
    a %= m
    if a == 0:
        raise ValueError("nghịch đảo modular không tồn tại cho 0")

    old_r, r = a, m
    old_s, s = 1, 0
    if trace:
        trace.add(f"Euclid mở rộng: tìm {a}^-1 mod {m}")

    while r:
        q = old_r // r
        if trace:
            trace.add(f"q={q}, r=({old_r}, {r}), hệ số s=({old_s}, {s})")
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s

    if old_r != 1:
        raise ValueError(f"nghịch đảo modular không tồn tại cho {a} mod {m}")

    inv = old_s % m
    if trace:
        trace.add(f"nghịch đảo = {inv}; kiểm tra ({a} * {inv}) mod {m} = {(a * inv) % m}")
    return inv


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for prime in small_primes:
        if n == prime:
            return True
        if n % prime == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    # Tất định cho các giá trị dạy học 64-bit phổ biến; đủ mạnh cho kiểm tra
    # probable-prime của các đường cong demo lớn hơn.
    for a in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]:
        if a >= n:
            continue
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

import pytest

from ecc.math_utils import modular_inverse


def test_modular_inverse():
    p = 17
    for value in range(1, p):
        inv = modular_inverse(value, p)
        assert (value * inv) % p == 1


def test_modular_inverse_rejects_non_invertible():
    with pytest.raises(ValueError):
        modular_inverse(6, 12)


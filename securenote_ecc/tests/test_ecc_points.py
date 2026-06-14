from ecc.point import Point
from ecc.presets import brainpool_p512r1, teaching_curve
import pytest


def test_point_addition_known_teaching_values():
    curve = teaching_curve()
    assert curve.point_add(Point(5, 1), Point(6, 3)) == Point(10, 6)


def test_point_doubling_known_teaching_value():
    curve = teaching_curve()
    assert curve.point_double(Point(5, 1)) == Point(6, 3)


def test_scalar_multiplication_order():
    curve = teaching_curve()
    assert curve.scalar_mult(curve.n, curve.g).is_infinity


def test_brainpool_p512_params():
    curve = brainpool_p512r1()
    curve.validate()
    assert curve.name == "brainpoolP512r1"
    assert curve.p.bit_length() == 512
    assert curve.h == 1
    assert curve.is_on_curve(curve.g)
    assert curve.scalar_mult(curve.n, curve.g).is_infinity


def test_addition_validates_invalid_point_even_with_infinity():
    curve = teaching_curve()
    invalid = Point(0, 0)
    assert not curve.is_on_curve(invalid)
    with pytest.raises(ValueError):
        curve.point_add(Point.infinity(), invalid)
    with pytest.raises(ValueError):
        curve.point_add(invalid, Point.infinity())


def test_doubling_validates_invalid_point():
    curve = teaching_curve()
    with pytest.raises(ValueError):
        curve.point_double(Point(0, 0))


def test_scalar_multiplication_validates_invalid_point_before_zero_shortcut():
    curve = teaching_curve()
    with pytest.raises(ValueError):
        curve.scalar_mult(0, Point(0, 0))

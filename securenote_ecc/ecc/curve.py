from __future__ import annotations

from dataclasses import dataclass

from .math_utils import is_probable_prime, modular_inverse
from .point import Point
from .trace import TraceLogger


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    g: Point
    n: int
    h: int = 1

    def validate(self) -> None:
        if not is_probable_prime(self.p):
            raise ValueError("p phải là số nguyên tố hoặc số nguyên tố xác suất (probable prime)")
        if (4 * pow(self.a, 3, self.p) + 27 * pow(self.b, 2, self.p)) % self.p == 0:
            raise ValueError("đường cong không hợp lệ: biệt thức bằng 0")
        if not self.is_on_curve(self.g):
            raise ValueError("điểm cơ sở G không nằm trên đường cong")
        if self.n <= 1:
            raise ValueError("bậc n của điểm cơ sở phải lớn hơn 1")

    def is_on_curve(self, point: Point) -> bool:
        if point.is_infinity:
            return True
        assert point.x is not None and point.y is not None
        left = pow(point.y, 2, self.p)
        right = (pow(point.x, 3, self.p) + self.a * point.x + self.b) % self.p
        return left == right

    def validate_point(self, point: Point) -> None:
        if point.is_infinity:
            raise ValueError("điểm vô cực không phải public key (khóa công khai) hợp lệ")
        if not self.is_on_curve(point):
            raise ValueError("điểm không nằm trên đường cong đang dùng")

    def point_neg(self, point: Point) -> Point:
        if point.is_infinity:
            return point
        assert point.x is not None and point.y is not None
        return Point(point.x, (-point.y) % self.p)

    def point_double(self, point: Point, trace: TraceLogger | None = None) -> Point:
        if point.is_infinity:
            if trace:
                trace.add("nhân đôi điểm vô cực: 2O = O")
            return point
        self.validate_point(point)
        assert point.x is not None and point.y is not None
        if point.y % self.p == 0:
            if trace:
                trace.add("nhân đôi điểm có y=0 cho kết quả là điểm vô cực O")
            return Point.infinity()

        numerator = (3 * point.x * point.x + self.a) % self.p
        denominator = (2 * point.y) % self.p
        inv = modular_inverse(denominator, self.p, trace)
        lam = (numerator * inv) % self.p
        x3 = (lam * lam - 2 * point.x) % self.p
        y3 = (lam * (point.x - x3) - point.y) % self.p
        result = Point(x3, y3)
        if trace:
            trace.add("nhân đôi điểm:")
            trace.add(f"lambda = (3*x1^2 + a) * inverse(2*y1) mod p = {lam}")
            trace.add(f"x3 = lambda^2 - 2*x1 mod p = {x3}")
            trace.add(f"y3 = lambda*(x1 - x3) - y1 mod p = {y3}")
        return result

    def point_add(self, left: Point, right: Point, trace: TraceLogger | None = None) -> Point:
        if left.is_infinity:
            if not right.is_infinity:
                self.validate_point(right)
            if trace:
                trace.add(f"O + {right.short()} = {right.short()}")
            return right
        if right.is_infinity:
            self.validate_point(left)
            if trace:
                trace.add(f"{left.short()} + O = {left.short()}")
            return left
        self.validate_point(left)
        self.validate_point(right)
        assert left.x is not None and left.y is not None
        assert right.x is not None and right.y is not None

        if left.x == right.x and (left.y + right.y) % self.p == 0:
            if trace:
                trace.add("P + (-P) = O, kết quả là điểm vô cực")
            return Point.infinity()
        if left == right:
            return self.point_double(left, trace)

        numerator = (right.y - left.y) % self.p
        denominator = (right.x - left.x) % self.p
        inv = modular_inverse(denominator, self.p, trace)
        lam = (numerator * inv) % self.p
        x3 = (lam * lam - left.x - right.x) % self.p
        y3 = (lam * (left.x - x3) - left.y) % self.p
        result = Point(x3, y3)
        if trace:
            trace.add("cộng hai điểm:")
            trace.add(f"lambda = (y2 - y1) * inverse(x2 - x1) mod p = {lam}")
            trace.add(f"x3 = lambda^2 - x1 - x2 mod p = {x3}")
            trace.add(f"y3 = lambda*(x1 - x3) - y1 mod p = {y3}")
        return result

    def scalar_mult(self, k: int, point: Point, trace: TraceLogger | None = None) -> Point:
        if not point.is_infinity:
            self.validate_point(point)
        if k == 0 or point.is_infinity:
            if trace:
                trace.add(f"{k} * P = O")
            return Point.infinity()
        if k < 0:
            return self.scalar_mult(-k, self.point_neg(point), trace)

        result = Point.infinity()
        addend = point
        bits = bin(k)[2:]
        if trace:
            trace.add(f"nhân vô hướng double-and-add: k={k}, bits={bits}")
        step = 0
        while k:
            if trace:
                trace.add(f"bước {step}: bit của k={k & 1}, kết quả={result.short()}, điểm cộng thêm={addend.short()}")
            if k & 1:
                result = self.point_add(result, addend, trace)
            addend = self.point_double(addend, trace)
            k >>= 1
            step += 1
        if trace:
            trace.add(f"kết quả nhân vô hướng = {result.short()}")
        return result

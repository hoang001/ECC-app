from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Point:
    x: int | None
    y: int | None

    @classmethod
    def infinity(cls) -> "Point":
        return cls(None, None)

    @property
    def is_infinity(self) -> bool:
        return self.x is None and self.y is None

    def to_tuple(self) -> tuple[int | None, int | None]:
        return self.x, self.y

    def short(self) -> str:
        if self.is_infinity:
            return "O"
        assert self.x is not None and self.y is not None
        return f"({hex(self.x)}, {hex(self.y)})"


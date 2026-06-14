from __future__ import annotations

from dataclasses import dataclass

from ecc.ecdsa import Signature
from ecc.ecies import ECIESPayload
from ecc.point import Point


@dataclass(frozen=True)
class Workspace:
    workspace_id: int | None
    name: str
    description: str
    curve_name: str
    p: str
    a: str
    b: str
    gx: str
    gy: str
    n: str
    h: int
    p_bit_length: int
    created_at: str
    note_count: int = 0


@dataclass(frozen=True)
class SecureNote:
    note_id: int | None
    workspace_id: int | None
    title: str
    payload: ECIESPayload
    signature: Signature
    author_fingerprint: str
    author_public_key: Point
    timestamp: int

    def ciphertext_preview(self, length: int = 32) -> str:
        suffix = "..." if len(self.payload.ciphertext) > length else ""
        return self.payload.ciphertext[:length] + suffix

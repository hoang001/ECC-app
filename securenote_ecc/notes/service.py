from __future__ import annotations

import time

from ecc import ecdsa, ecies
from ecc.curve import Curve
from ecc.keygen import KeyPair
from ecc.point import Point
from ecc.trace import TraceLogger
from notes.models import SecureNote
from notes.storage import NoteStorage


def canonical_note_package(title: str, ciphertext: str, timestamp: int, author_fingerprint: str) -> bytes:
    return f"SecureNote-ECC-v1|{title}|{ciphertext}|{timestamp}|{author_fingerprint}".encode("utf-8")


class NoteService:
    def __init__(self, curve: Curve, storage: NoteStorage) -> None:
        self.curve = curve
        self.storage = storage

    def create_encrypted_signed_note(
        self,
        title: str,
        content: str,
        author: KeyPair,
        recipient_public_key: Point,
        workspace_id: int | None = None,
        trace: TraceLogger | None = None,
    ) -> SecureNote:
        self.curve.validate_point(author.public_key)
        self.curve.validate_point(recipient_public_key)
        payload = ecies.encrypt(self.curve, recipient_public_key, content.encode("utf-8"), trace)
        timestamp = payload.timestamp or int(time.time())
        message = canonical_note_package(title, payload.ciphertext, timestamp, author.fingerprint)
        signature = ecdsa.sign(self.curve, author, message, trace)
        note = SecureNote(None, workspace_id, title, payload, signature, author.fingerprint, author.public_key, timestamp)
        return self.storage.save(note)

    def verify_note_signature(self, note: SecureNote, trace: TraceLogger | None = None) -> bool:
        message = canonical_note_package(note.title, note.payload.ciphertext, note.timestamp, note.author_fingerprint)
        return ecdsa.verify(self.curve, note.author_public_key, message, note.signature, trace)

    def read_note(self, note: SecureNote, recipient_private_key: int, trace: TraceLogger | None = None) -> str:
        if not self.verify_note_signature(note, trace):
            raise ValueError("Xác minh chữ ký thất bại: không thể tin cậy tính xác thực của ghi chú.")
        plaintext = ecies.decrypt(self.curve, recipient_private_key, note.payload, trace)
        return plaintext.decode("utf-8")

    def tamper_ciphertext(self, note: SecureNote) -> SecureNote:
        raw = bytearray(note.payload.ciphertext.encode("ascii"))
        if not raw:
            raise ValueError("không thể chỉnh sửa ciphertext rỗng")
        raw[0] = ord("A") if raw[0] != ord("A") else ord("B")
        tampered_payload = ecies.ECIESPayload(
            note.payload.algorithm,
            note.payload.curve_name,
            note.payload.rx,
            note.payload.ry,
            raw.decode("ascii"),
            note.payload.tag,
            note.payload.timestamp,
            note.payload.recipient_fingerprint,
            note.payload.salt,
            note.payload.nonce,
            note.payload.aad,
        )
        if note.note_id is not None:
            self.storage.replace_payload(note.note_id, tampered_payload)
        return SecureNote(
            note.note_id,
            note.workspace_id,
            note.title,
            tampered_payload,
            note.signature,
            note.author_fingerprint,
            note.author_public_key,
            note.timestamp,
        )

    def tamper_tag(self, note: SecureNote) -> SecureNote:
        raw = bytearray(note.payload.tag.encode("ascii"))
        if not raw:
            raise ValueError("không thể chỉnh sửa AES-GCM tag rỗng")
        raw[0] = ord("A") if raw[0] != ord("A") else ord("B")
        tampered_payload = ecies.ECIESPayload(
            note.payload.algorithm,
            note.payload.curve_name,
            note.payload.rx,
            note.payload.ry,
            note.payload.ciphertext,
            raw.decode("ascii"),
            note.payload.timestamp,
            note.payload.recipient_fingerprint,
            note.payload.salt,
            note.payload.nonce,
            note.payload.aad,
        )
        if note.note_id is not None:
            self.storage.replace_payload(note.note_id, tampered_payload)
        return SecureNote(
            note.note_id,
            note.workspace_id,
            note.title,
            tampered_payload,
            note.signature,
            note.author_fingerprint,
            note.author_public_key,
            note.timestamp,
        )

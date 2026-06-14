import pytest
import sqlite3

from ecc.keygen import generate_keypair
from ecc.presets import brainpool_p512r1
from notes.service import NoteService
from notes.storage import NoteStorage


def test_note_create_read_and_tamper(tmp_path):
    curve = brainpool_p512r1()
    alice = generate_keypair(curve)
    bob = generate_keypair(curve)
    storage = NoteStorage(tmp_path / "notes.sqlite3")
    service = NoteService(curve, storage)
    workspace = storage.create_workspace("Ghi chú môn mật mã", "workspace test")

    note = service.create_encrypted_signed_note("demo", "hello Bob", alice, bob.public_key, workspace.workspace_id)
    assert note.note_id is not None
    assert note.workspace_id == workspace.workspace_id
    assert service.verify_note_signature(note)
    assert service.read_note(note, bob.private_key) == "hello Bob"

    stored = storage.get(note.note_id)
    assert stored is not None
    assert "hello Bob" not in stored.payload.ciphertext
    with sqlite3.connect(tmp_path / "notes.sqlite3") as conn:
        serialized_db_rows = repr(conn.execute("SELECT * FROM notes").fetchall())
    assert "hello Bob" not in serialized_db_rows

    tampered = service.tamper_ciphertext(note)
    assert not service.verify_note_signature(tampered)
    with pytest.raises(ValueError, match="Xác minh chữ ký thất bại"):
        service.read_note(tampered, bob.private_key)

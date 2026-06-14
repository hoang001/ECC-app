import sqlite3

from ecc.keygen import generate_keypair
from ecc.presets import brainpool_p512r1
from notes.service import NoteService
from notes.storage import NoteStorage


def test_create_workspace_brainpool(tmp_path):
    storage = NoteStorage(tmp_path / "notes.sqlite3")
    workspace = storage.create_workspace("Ghi chú môn mật mã", "demo")

    assert workspace.workspace_id is not None
    assert workspace.curve_name == "brainpoolP512r1"
    assert workspace.p_bit_length == 512
    assert workspace.h == 1
    assert workspace.p
    assert workspace.a
    assert workspace.b
    assert workspace.gx
    assert workspace.gy
    assert workspace.n


def test_workspace_default_curve(tmp_path):
    storage = NoteStorage(tmp_path / "notes.sqlite3")
    workspace = storage.create_workspace("Tài liệu cá nhân")
    curve = brainpool_p512r1()

    assert workspace.curve_name == curve.name
    assert workspace.p == hex(curve.p)
    assert workspace.a == hex(curve.a)
    assert workspace.b == hex(curve.b)
    assert workspace.gx == hex(curve.g.x)
    assert workspace.gy == hex(curve.g.y)
    assert workspace.n == hex(curve.n)


def test_note_belongs_to_workspace(tmp_path):
    curve = brainpool_p512r1()
    storage = NoteStorage(tmp_path / "notes.sqlite3")
    service = NoteService(curve, storage)
    workspace = storage.create_workspace("Demo Alice-Bob")
    alice = generate_keypair(curve)
    bob = generate_keypair(curve)

    note = service.create_encrypted_signed_note("demo", "workspace scoped secret", alice, bob.public_key, workspace.workspace_id)
    stored = storage.get(note.note_id)

    assert stored is not None
    assert stored.workspace_id == workspace.workspace_id
    assert storage.list_notes_for_workspace(workspace.workspace_id) == [stored]


def test_no_plaintext_in_database(tmp_path):
    curve = brainpool_p512r1()
    storage = NoteStorage(tmp_path / "notes.sqlite3")
    service = NoteService(curve, storage)
    workspace = storage.create_workspace("Ghi chú môn mật mã")
    alice = generate_keypair(curve)
    bob = generate_keypair(curve)
    plaintext = "noi dung cuc ky rieng tu 512-bit"

    service.create_encrypted_signed_note("demo", plaintext, alice, bob.public_key, workspace.workspace_id)

    with sqlite3.connect(tmp_path / "notes.sqlite3") as conn:
        rows = repr(conn.execute("SELECT * FROM notes").fetchall())
    assert plaintext not in rows

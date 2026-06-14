import json

import pytest

from ecc.presets import brainpool_p512r1
from storage.json_store import JsonStore


def test_default_users_json_created(tmp_path):
    store = JsonStore(tmp_path / "data")

    users = store.load_users()
    assert {user["user_id"] for user in users} >= {"alice", "bob"}
    assert (tmp_path / "data" / "users.json").exists()
    assert (tmp_path / "data" / "workspaces.json").exists()
    assert (tmp_path / "data" / "notes.json").exists()
    assert (tmp_path / "data" / "app_state.json").exists()


def test_change_display_name_from_json(tmp_path):
    store = JsonStore(tmp_path / "data")
    users = store.load_users()
    users[0]["display_name"] = "Huy"
    store.save_users(users)

    reloaded = JsonStore(tmp_path / "data").get_user("alice")
    assert reloaded is not None
    assert reloaded["display_name"] == "Huy"


def test_generate_key_for_user(tmp_path):
    store = JsonStore(tmp_path / "data")
    user = store.generate_key_for_user("alice", brainpool_p512r1())

    assert user["private_key_hex"].startswith("0x")
    assert user["public_key_x"].startswith("0x")
    assert user["public_key_y"].startswith("0x")
    assert user["fingerprint"]


def test_create_note_json_storage_without_plaintext(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)
    store.generate_key_for_user("bob", curve)
    plaintext = "nội dung bí mật không được lưu plaintext"

    note = store.create_secure_note(
        title="demo",
        content=plaintext,
        author_user_id="alice",
        recipient_user_id="bob",
        workspace_id="crypto_class",
        curve=curve,
    )

    assert note["note_id"].startswith("note_")
    raw_notes = (tmp_path / "data" / "notes.json").read_text(encoding="utf-8")
    assert plaintext not in raw_notes
    assert "ciphertext" in raw_notes


def test_recipient_can_decrypt_and_non_recipient_cannot(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)
    store.generate_key_for_user("bob", curve)
    users = store.load_users()
    users.append(
        {
            "user_id": "charlie",
            "display_name": "Charlie",
            "description": "Người không phải recipient",
            "password": "charlie123",
            "private_key_hex": "",
            "public_key_x": "",
            "public_key_y": "",
            "fingerprint": "",
            "created_at": "",
        }
    )
    store.save_users(users)
    store.generate_key_for_user("charlie", curve)

    note = store.create_secure_note(
        title="demo",
        content="hello Bob",
        author_user_id="alice",
        recipient_user_id="bob",
        workspace_id="crypto_class",
        curve=curve,
    )

    assert store.decrypt_note_for_user(note, "bob", curve) == "hello Bob"
    with pytest.raises(ValueError, match="không phải người nhận"):
        store.decrypt_note_for_user(note, "charlie", curve)


def test_personal_note_can_be_decrypted_by_author(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)

    note = store.create_secure_note(
        title="personal",
        content="ghi chú của riêng tôi",
        author_user_id="alice",
        recipient_user_id="alice",
        workspace_id="crypto_class",
        note_type="personal",
        curve=curve,
    )

    assert note["note_type"] == "personal"
    assert note["access"][0]["user_id"] == "alice"
    assert store.decrypt_note_for_user(note, "alice", curve) == "ghi chú của riêng tôi"


def test_shared_note_author_and_recipient_can_decrypt(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)
    store.generate_key_for_user("bob", curve)

    note = store.create_secure_note(
        title="shared",
        content="nội dung chia sẻ",
        author_user_id="alice",
        recipient_user_id="bob",
        workspace_id="crypto_class",
        note_type="shared",
        curve=curve,
    )

    assert {entry["user_id"] for entry in note["access"]} == {"alice", "bob"}
    assert store.decrypt_note_for_user(note, "alice", curve) == "nội dung chia sẻ"
    assert store.decrypt_note_for_user(note, "bob", curve) == "nội dung chia sẻ"


def test_signature_verify_from_author_public_key(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)
    store.generate_key_for_user("bob", curve)

    note = store.create_secure_note(
        title="demo",
        content="hello Bob",
        author_user_id="alice",
        recipient_user_id="bob",
        workspace_id="crypto_class",
        curve=curve,
    )

    assert store.verify_note_signature(note, curve)


def test_tamper_note_fails(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)
    store.generate_key_for_user("bob", curve)
    note = store.create_secure_note(
        title="demo",
        content="hello Bob",
        author_user_id="alice",
        recipient_user_id="bob",
        workspace_id="crypto_class",
        curve=curve,
    )

    tampered_ciphertext = store.tampered_copy(note, "ciphertext")
    assert not store.verify_note_signature(tampered_ciphertext, curve)
    with pytest.raises(ValueError):
        store.decrypt_note_for_user(tampered_ciphertext, "bob", curve)

    tampered_tag = store.tampered_copy(note, "tag")
    with pytest.raises(ValueError, match="chỉnh sửa|chữ ký"):
        store.decrypt_note_for_user(tampered_tag, "bob", curve)


def test_json_notes_have_author_and_recipient(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)
    store.generate_key_for_user("bob", curve)
    note = store.create_secure_note(
        title="demo",
        content="hello Bob",
        author_user_id="alice",
        recipient_user_id="bob",
        workspace_id="crypto_class",
        curve=curve,
    )

    assert note["author_user_id"] == "alice"
    assert note["recipient_user_id"] == "bob"
    stored = json.loads((tmp_path / "data" / "notes.json").read_text(encoding="utf-8"))
    assert stored[0]["author_user_id"] == "alice"
    assert stored[0]["recipient_user_id"] == "bob"


def test_ecdh_simulation_does_not_create_note(tmp_path):
    store = JsonStore(tmp_path / "data")
    curve = brainpool_p512r1()
    store.generate_key_for_user("alice", curve)
    store.generate_key_for_user("bob", curve)

    before = store.load_notes()
    result = store.simulate_ecdh("alice", "bob", curve)
    after = store.load_notes()

    assert result["matches"] is True
    assert result["sender_user_id"] == "alice"
    assert result["recipient_user_id"] == "bob"
    assert result["r"].x is not None
    assert result["s_sender"].x == result["s_recipient"].x
    assert after == before

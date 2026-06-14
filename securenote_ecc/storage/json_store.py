from __future__ import annotations

import json
import re
import secrets
import time
from pathlib import Path
from typing import Any

from ecc import ecdsa, ecies
from ecc.curve import Curve
from ecc.ecdsa import Signature
from ecc.ecies import ECIESPayload
from ecc.keygen import KeyPair, generate_keypair, keypair_from_private
from ecc.point import Point
from ecc.presets import brainpool_p512r1
from ecc.custom_curve import CustomCurveParams
from ecc.trace import TraceLogger
from notes.service import canonical_note_package


DEFAULT_DATA_DIR = Path("data")


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _slug(value: str) -> str:
    text = re.sub(r"[^a-zA-Z0-9]+", "_", value.strip().lower()).strip("_")
    return text or "workspace"


def _curve_snapshot(curve: Curve) -> dict[str, Any]:
    assert curve.g.x is not None and curve.g.y is not None
    return {
        "p": hex(curve.p),
        "a": hex(curve.a),
        "b": hex(curve.b),
        "gx": hex(curve.g.x),
        "gy": hex(curve.g.y),
        "n": hex(curve.n),
        "h": curve.h,
    }


def canonical_access_package(title: str, access: list[dict[str, Any]], timestamp: int, author_fingerprint: str) -> bytes:
    parts = []
    for item in sorted(access, key=lambda entry: (str(entry.get("user_id", "")), str(entry.get("role", "")))):
        payload = item.get("payload", {})
        parts.append(f"{item.get('user_id')}:{item.get('role')}:{payload.get('ciphertext')}:{payload.get('tag')}")
    access_digest = "|".join(parts)
    return f"SecureNote-ECC-v2|{title}|{access_digest}|{timestamp}|{author_fingerprint}".encode("utf-8")


def default_users() -> list[dict[str, Any]]:
    created_at = _now()
    return [
        {
            "user_id": "alice",
            "display_name": "Alice",
            "description": "Người tạo ghi chú / tác giả",
            "password": "alice123",
            "private_key_hex": "",
            "public_key_x": "",
            "public_key_y": "",
            "fingerprint": "",
            "created_at": created_at,
        },
        {
            "user_id": "bob",
            "display_name": "Bob",
            "description": "Người nhận ghi chú",
            "password": "bob123",
            "private_key_hex": "",
            "public_key_x": "",
            "public_key_y": "",
            "fingerprint": "",
            "created_at": created_at,
        },
    ]


def default_workspaces() -> list[dict[str, Any]]:
    curve = brainpool_p512r1()
    curve.validate()
    return [
        {
            "workspace_id": "crypto_class",
            "name": "Ghi chú môn mật mã",
            "description": "Workspace demo cho môn Mật mã và An toàn thông tin",
            "curve_name": curve.name,
            "p_bit_length": curve.p.bit_length(),
            "created_by": "alice",
            "created_at": _now(),
            "curve_snapshot": _curve_snapshot(curve),
        }
    ]


def default_app_state() -> dict[str, Any]:
    return {"current_user_id": None, "current_workspace_id": "crypto_class", "theme": "light"}


class JsonStore:
    def __init__(self, data_dir: str | Path = DEFAULT_DATA_DIR) -> None:
        self.data_dir = Path(data_dir)
        self.users_path = self.data_dir / "users.json"
        self.workspaces_path = self.data_dir / "workspaces.json"
        self.notes_path = self.data_dir / "notes.json"
        self.app_state_path = self.data_dir / "app_state.json"
        self.generated_primes_path = self.data_dir / "generated_primes.json"
        self.custom_curves_path = self.data_dir / "custom_curves.json"
        self.ensure_data_files()

    def ensure_data_files(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.users_path.exists():
            self.save_users(default_users())
        if not self.workspaces_path.exists():
            self.save_workspaces(default_workspaces())
        if not self.notes_path.exists():
            self.save_notes([])
        if not self.app_state_path.exists():
            self.save_app_state(default_app_state())
        if not self.generated_primes_path.exists():
            self.save_generated_primes([])
        if not self.custom_curves_path.exists():
            self.save_custom_curves([])

    def _load_json(self, path: Path, fallback: Any) -> Any:
        try:
            with path.open("r", encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            self.ensure_data_files()
            return fallback
        except json.JSONDecodeError as exc:
            raise ValueError(f"File JSON bị lỗi định dạng: {path}") from exc

    def _save_json(self, path: Path, data: Any) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")

    def load_users(self) -> list[dict[str, Any]]:
        return list(self._load_json(self.users_path, []))

    def save_users(self, users: list[dict[str, Any]]) -> None:
        self._save_json(self.users_path, users)

    def load_workspaces(self) -> list[dict[str, Any]]:
        return list(self._load_json(self.workspaces_path, []))

    def save_workspaces(self, workspaces: list[dict[str, Any]]) -> None:
        self._save_json(self.workspaces_path, workspaces)

    def load_notes(self) -> list[dict[str, Any]]:
        return list(self._load_json(self.notes_path, []))

    def save_notes(self, notes: list[dict[str, Any]]) -> None:
        self._save_json(self.notes_path, notes)

    def load_generated_primes(self) -> list[dict[str, Any]]:
        return list(self._load_json(self.generated_primes_path, []))

    def save_generated_primes(self, primes: list[dict[str, Any]]) -> None:
        self._save_json(self.generated_primes_path, primes)

    def load_custom_curves(self) -> list[dict[str, Any]]:
        return list(self._load_json(self.custom_curves_path, []))

    def save_custom_curves(self, curves: list[dict[str, Any]]) -> None:
        self._save_json(self.custom_curves_path, curves)

    def load_app_state(self) -> dict[str, Any]:
        return dict(self._load_json(self.app_state_path, default_app_state()))

    def save_app_state(self, state: dict[str, Any]) -> None:
        self._save_json(self.app_state_path, state)

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        return next((user for user in self.load_users() if user.get("user_id") == user_id), None)

    def update_user(self, updated_user: dict[str, Any]) -> None:
        users = self.load_users()
        for idx, user in enumerate(users):
            if user.get("user_id") == updated_user.get("user_id"):
                users[idx] = updated_user
                self.save_users(users)
                return
        users.append(updated_user)
        self.save_users(users)

    def authenticate(self, user_id: str, password: str) -> bool:
        user = self.get_user(user_id)
        return bool(user and user.get("password") == password)

    def set_current_user(self, user_id: str | None) -> None:
        state = self.load_app_state()
        state["current_user_id"] = user_id
        self.save_app_state(state)

    def set_current_workspace(self, workspace_id: str | None) -> None:
        state = self.load_app_state()
        state["current_workspace_id"] = workspace_id
        self.save_app_state(state)

    def user_has_key(self, user: dict[str, Any]) -> bool:
        return bool(user.get("private_key_hex") and user.get("public_key_x") and user.get("public_key_y"))

    def keypair_from_user(self, user: dict[str, Any], curve: Curve | None = None) -> KeyPair:
        curve = curve or brainpool_p512r1()
        private_hex = str(user.get("private_key_hex", "")).strip()
        if not private_hex:
            raise ValueError("Người dùng chưa có private key.")
        return keypair_from_private(curve, int(private_hex, 16))

    def public_key_from_user(self, user: dict[str, Any], curve: Curve | None = None) -> Point:
        curve = curve or brainpool_p512r1()
        if not user.get("public_key_x") or not user.get("public_key_y"):
            raise ValueError("Người dùng chưa có public key.")
        point = Point(int(user["public_key_x"], 16), int(user["public_key_y"], 16))
        curve.validate_point(point)
        return point

    def generate_key_for_user(self, user_id: str, curve: Curve | None = None, trace: TraceLogger | None = None) -> dict[str, Any]:
        curve = curve or brainpool_p512r1()
        user = self.get_user(user_id)
        if user is None:
            raise ValueError("Người dùng không tồn tại.")
        keypair = generate_keypair(curve, trace)
        user = dict(user)
        user["private_key_hex"] = hex(keypair.private_key)
        user["public_key_x"] = hex(keypair.public_key.x or 0)
        user["public_key_y"] = hex(keypair.public_key.y or 0)
        user["fingerprint"] = keypair.fingerprint
        if not user.get("created_at"):
            user["created_at"] = _now()
        self.update_user(user)
        return user

    def get_workspace(self, workspace_id: str) -> dict[str, Any] | None:
        return next((workspace for workspace in self.load_workspaces() if workspace.get("workspace_id") == workspace_id), None)

    def _next_id(self, prefix: str, rows: list[dict[str, Any]], field: str) -> str:
        max_id = 0
        for row in rows:
            value = str(row.get(field, ""))
            if value.startswith(f"{prefix}_"):
                try:
                    max_id = max(max_id, int(value.removeprefix(f"{prefix}_")))
                except ValueError:
                    continue
        return f"{prefix}_{max_id + 1:03d}"

    def save_generated_prime_record(
        self,
        p: int,
        bits: int,
        rounds: int,
        *,
        source: str = "prime_generation",
        candidate_count: int | None = None,
        generation_time_ms: int | None = None,
        time_limit_seconds: int | None = None,
        total_time_ms: int | None = None,
    ) -> dict[str, Any]:
        primes = self.load_generated_primes()
        record = {
            "prime_id": self._next_id("p512" if bits == 512 else f"p{bits}", primes, "prime_id"),
            "bits": bits,
            "p": hex(p),
            "test": "Miller-Rabin",
            "source": source,
            "rounds": rounds,
            "candidate_count": candidate_count,
            "generation_time_ms": generation_time_ms,
            "time_limit_seconds": time_limit_seconds,
            "total_time_ms": total_time_ms,
            "created_at": _now(),
        }
        primes.append(record)
        self.save_generated_primes(primes)
        return record

    def save_custom_curve_record(self, params: CustomCurveParams, p_ref: str | None = None) -> dict[str, Any]:
        curves = self.load_custom_curves()
        assert params.g.x is not None and params.g.y is not None
        record = {
            "curve_id": self._next_id("custom_curve", curves, "curve_id"),
            "curve_name": params.name,
            "p_ref": p_ref,
            "p": hex(params.p),
            "a": hex(params.a),
            "b": hex(params.b),
            "gx": hex(params.g.x),
            "gy": hex(params.g.y),
            "n": hex(params.n) if params.n is not None else None,
            "h": params.h,
            "purpose": params.purpose,
            "warning": params.warning,
            "created_at": _now(),
        }
        curves.append(record)
        self.save_custom_curves(curves)
        return record

    def create_workspace(
        self,
        name: str,
        description: str,
        created_by: str,
        curve: Curve | None = None,
        custom_curve: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        curve = curve or brainpool_p512r1()
        if custom_curve is None:
            curve.validate()
        workspaces = self.load_workspaces()
        base_id = _slug(name)
        workspace_id = base_id
        suffix = 2
        existing_ids = {workspace.get("workspace_id") for workspace in workspaces}
        while workspace_id in existing_ids:
            workspace_id = f"{base_id}_{suffix}"
            suffix += 1
        if custom_curve is None:
            workspace = {
                "workspace_id": workspace_id,
                "name": name,
                "description": description,
                "curve_name": curve.name,
                "curve_mode": "brainpool",
                "crypto_enabled": True,
                "p_bit_length": curve.p.bit_length(),
                "created_by": created_by,
                "created_at": _now(),
                "curve_snapshot": _curve_snapshot(curve),
            }
        else:
            workspace = {
                "workspace_id": workspace_id,
                "name": name,
                "description": description,
                "curve_name": custom_curve.get("curve_name", "Generated custom curve"),
                "curve_mode": "custom_generated",
                "custom_curve_id": custom_curve.get("curve_id"),
                "crypto_enabled": bool(custom_curve.get("n")),
                "p_bit_length": int(str(custom_curve.get("p", "0")).removeprefix("0x"), 16).bit_length(),
                "created_by": created_by,
                "created_at": _now(),
                "curve_snapshot": {
                    "p": custom_curve.get("p"),
                    "a": custom_curve.get("a"),
                    "b": custom_curve.get("b"),
                    "gx": custom_curve.get("gx"),
                    "gy": custom_curve.get("gy"),
                    "n": custom_curve.get("n"),
                    "h": custom_curve.get("h"),
                    "warning": custom_curve.get("warning"),
                },
            }
        workspaces.append(workspace)
        self.save_workspaces(workspaces)
        self.set_current_workspace(workspace_id)
        return workspace

    def _next_note_id(self) -> str:
        max_id = 0
        for note in self.load_notes():
            value = str(note.get("note_id", ""))
            if value.startswith("note_"):
                try:
                    max_id = max(max_id, int(value.removeprefix("note_")))
                except ValueError:
                    continue
        return f"note_{max_id + 1:03d}"

    def create_note(self, note: dict[str, Any]) -> dict[str, Any]:
        notes = self.load_notes()
        stored = dict(note)
        stored.setdefault("note_id", self._next_note_id())
        stored.setdefault("created_at", _now())
        stored.setdefault("updated_at", stored["created_at"])
        notes.append(stored)
        self.save_notes(notes)
        return stored

    def create_secure_note(
        self,
        *,
        title: str,
        content: str,
        author_user_id: str,
        recipient_user_id: str,
        workspace_id: str,
        note_type: str = "shared",
        curve: Curve | None = None,
        trace: TraceLogger | None = None,
    ) -> dict[str, Any]:
        curve = curve or brainpool_p512r1()
        author = self.get_user(author_user_id)
        recipient = self.get_user(recipient_user_id)
        if author is None or recipient is None:
            raise ValueError("Thiếu tác giả hoặc người nhận.")
        if note_type not in {"personal", "shared"}:
            raise ValueError("note_type phải là personal hoặc shared")
        if note_type == "personal" and recipient_user_id != author_user_id:
            raise ValueError("Ghi chú cá nhân phải mã hóa cho chính người tạo.")
        if note_type == "shared" and recipient_user_id == author_user_id:
            raise ValueError("Ghi chú chia sẻ cần người nhận khác tác giả.")
        author_keypair = self.keypair_from_user(author, curve)
        access_targets = [(recipient_user_id, "owner" if note_type == "personal" else "recipient")]
        if note_type == "shared":
            access_targets.append((author_user_id, "author"))
        access: list[dict[str, Any]] = []
        for target_user_id, role in access_targets:
            target_user = self.get_user(target_user_id)
            if target_user is None:
                raise ValueError("Người dùng trong access list không tồn tại.")
            target_public_key = self.public_key_from_user(target_user, curve)
            payload = ecies.encrypt(curve, target_public_key, content.encode("utf-8"), trace)
            access.append({"user_id": target_user_id, "role": role, "payload": payload.to_dict()})
        timestamp = int(access[0]["payload"]["timestamp"])
        message = canonical_access_package(title, access, timestamp, author_keypair.fingerprint)
        signature = ecdsa.sign(curve, author_keypair, message, trace)
        return self.create_note(
            {
                "note_id": self._next_note_id(),
                "workspace_id": workspace_id,
                "note_type": note_type,
                "title": title,
                "author_user_id": author_user_id,
                "recipient_user_id": recipient_user_id,
                "access": access,
                "signature": {
                    "algorithm": "ECDSA-SHA512",
                    "r": hex(signature.r),
                    "s": hex(signature.s),
                    "author_fingerprint": author_keypair.fingerprint,
                },
                "created_at": _now(),
                "updated_at": _now(),
            }
        )

    def get_note(self, note_id: str) -> dict[str, Any] | None:
        return next((note for note in self.load_notes() if note.get("note_id") == note_id), None)

    def update_note(self, updated_note: dict[str, Any]) -> None:
        notes = self.load_notes()
        for idx, note in enumerate(notes):
            if note.get("note_id") == updated_note.get("note_id"):
                updated_note = dict(updated_note)
                updated_note["updated_at"] = _now()
                notes[idx] = updated_note
                self.save_notes(notes)
                return
        raise ValueError("Ghi chú không tồn tại.")

    def normalize_note(self, note: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(note)
        if "access" in normalized:
            return normalized
        payload = normalized.get("payload")
        recipient_user_id = normalized.get("recipient_user_id")
        if payload and recipient_user_id:
            normalized["note_type"] = normalized.get("note_type", "shared")
            normalized["access"] = [
                {
                    "user_id": recipient_user_id,
                    "role": "recipient",
                    "payload": payload,
                }
            ]
        return normalized

    def _access_entry_for_user(self, note: dict[str, Any], user_id: str) -> dict[str, Any] | None:
        normalized = self.normalize_note(note)
        return next((entry for entry in normalized.get("access", []) if entry.get("user_id") == user_id), None)

    def list_accessible_notes(self, user_id: str, workspace_id: str | None = None) -> list[dict[str, Any]]:
        notes = [self.normalize_note(note) for note in self.load_notes() if self._access_entry_for_user(note, user_id)]
        if workspace_id:
            notes = [note for note in notes if note.get("workspace_id") == workspace_id]
        return notes

    def list_notes_for_user(self, user_id: str, workspace_id: str | None = None) -> list[dict[str, Any]]:
        notes = [note for note in self.load_notes() if note.get("recipient_user_id") == user_id]
        if workspace_id:
            notes = [note for note in notes if note.get("workspace_id") == workspace_id]
        return [self.normalize_note(note) for note in notes]

    def list_sent_notes(self, user_id: str, workspace_id: str | None = None) -> list[dict[str, Any]]:
        notes = [note for note in self.load_notes() if note.get("author_user_id") == user_id]
        if workspace_id:
            notes = [note for note in notes if note.get("workspace_id") == workspace_id]
        return [self.normalize_note(note) for note in notes]

    def list_workspace_notes(self, workspace_id: str) -> list[dict[str, Any]]:
        return [self.normalize_note(note) for note in self.load_notes() if note.get("workspace_id") == workspace_id]

    def verify_note_signature(self, note: dict[str, Any], curve: Curve | None = None, trace: TraceLogger | None = None) -> bool:
        curve = curve or brainpool_p512r1()
        legacy_payload = "payload" in note and "access" not in note
        note = self.normalize_note(note)
        author = self.get_user(str(note.get("author_user_id")))
        if author is None:
            return False
        try:
            author_public = self.public_key_from_user(author, curve)
            signature = Signature(int(note["signature"]["r"], 16), int(note["signature"]["s"], 16))
            author_fp = str(note["signature"].get("author_fingerprint", author.get("fingerprint", "")))
            if legacy_payload:
                payload = ECIESPayload.from_dict(note["payload"])
                message = canonical_note_package(str(note["title"]), payload.ciphertext, payload.timestamp, author_fp)
            else:
                timestamp = int(note["access"][0]["payload"]["timestamp"])
                message = canonical_access_package(str(note["title"]), note["access"], timestamp, author_fp)
            return ecdsa.verify(curve, author_public, message, signature, trace)
        except (KeyError, TypeError, ValueError):
            return False

    def decrypt_note_for_user(
        self,
        note: dict[str, Any],
        user_id: str,
        curve: Curve | None = None,
        trace: TraceLogger | None = None,
    ) -> str:
        curve = curve or brainpool_p512r1()
        note = self.normalize_note(note)
        access_entry = self._access_entry_for_user(note, user_id)
        if access_entry is None:
            raise ValueError("Bạn không phải người nhận hoặc người có quyền đọc ghi chú này nên không thể giải mã.")
        if not self.verify_note_signature(note, curve, trace):
            raise ValueError("Xác minh chữ ký thất bại: không thể tin cậy tính xác thực của ghi chú.")
        user = self.get_user(user_id)
        if user is None:
            raise ValueError("Người dùng không tồn tại.")
        keypair = self.keypair_from_user(user, curve)
        payload = ECIESPayload.from_dict(access_entry["payload"])
        return ecies.decrypt(curve, keypair.private_key, payload, trace).decode("utf-8")

    def tampered_copy(self, note: dict[str, Any], target: str, new_value: str | None = None, user_id: str | None = None) -> dict[str, Any]:
        tampered = json.loads(json.dumps(note))
        tampered = self.normalize_note(tampered)
        access = tampered.get("access", [])
        if not access:
            raise ValueError("ghi chú không có payload để chỉnh sửa")
        entry = next((item for item in access if item.get("user_id") == user_id), access[0])
        payload = dict(entry["payload"])
        if target == "ciphertext":
            if new_value is None:
                raw = bytearray(payload["ciphertext"].encode("ascii"))
                if not raw:
                    raise ValueError("không thể chỉnh sửa ciphertext rỗng")
                raw[0] = ord("A") if raw[0] != ord("A") else ord("B")
                new_value = raw.decode("ascii")
            payload["ciphertext"] = new_value
        elif target == "tag":
            if new_value is None:
                raw = bytearray(payload["tag"].encode("ascii"))
                if not raw:
                    raise ValueError("không thể chỉnh sửa AES-GCM tag rỗng")
                raw[0] = ord("A") if raw[0] != ord("A") else ord("B")
                new_value = raw.decode("ascii")
            payload["tag"] = new_value
        elif target == "aad":
            if new_value is None:
                raw = bytearray(payload["aad"].encode("ascii"))
                if not raw:
                    raise ValueError("không thể chỉnh sửa AAD rỗng")
                raw[0] = ord("A") if raw[0] != ord("A") else ord("B")
                new_value = raw.decode("ascii")
            payload["aad"] = new_value
        else:
            raise ValueError("target tamper không hợp lệ")
        entry["payload"] = payload
        return tampered

    def simulate_ecdh(self, sender_user_id: str, recipient_user_id: str, curve: Curve | None = None, trace: TraceLogger | None = None) -> dict[str, Any]:
        curve = curve or brainpool_p512r1()
        sender = self.get_user(sender_user_id)
        recipient = self.get_user(recipient_user_id)
        if sender is None or recipient is None:
            raise ValueError("Thiếu sender hoặc recipient.")
        recipient_public = self.public_key_from_user(recipient, curve)
        recipient_keypair = self.keypair_from_user(recipient, curve)
        k = secrets.randbelow(curve.n - 1) + 1
        r_point = curve.scalar_mult(k, curve.g, trace)
        s_sender = curve.scalar_mult(k, recipient_public, trace)
        s_recipient = curve.scalar_mult(recipient_keypair.private_key, r_point, trace)
        return {
            "sender_user_id": sender_user_id,
            "recipient_user_id": recipient_user_id,
            "k": k,
            "r": r_point,
            "s_sender": s_sender,
            "s_recipient": s_recipient,
            "matches": (not s_sender.is_infinity and not s_recipient.is_infinity and s_sender.x == s_recipient.x),
        }

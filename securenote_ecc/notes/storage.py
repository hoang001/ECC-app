from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from ecc.ecdsa import Signature
from ecc.ecies import ECIESPayload
from ecc.point import Point
from ecc.presets import brainpool_p512r1
from notes.models import SecureNote, Workspace


class NoteStorage:
    def __init__(self, db_path: str | Path = "securenote_ecc.sqlite3") -> None:
        self.db_path = Path(db_path)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workspaces (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    description TEXT,
                    curve_name TEXT NOT NULL,
                    p TEXT NOT NULL,
                    a TEXT NOT NULL,
                    b TEXT NOT NULL,
                    gx TEXT NOT NULL,
                    gy TEXT NOT NULL,
                    n TEXT NOT NULL,
                    h INTEGER NOT NULL,
                    p_bit_length INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    workspace_id INTEGER,
                    title TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature_json TEXT NOT NULL,
                    author_fingerprint TEXT NOT NULL,
                    author_public_x TEXT NOT NULL,
                    author_public_y TEXT NOT NULL,
                    timestamp INTEGER NOT NULL
                )
                """
            )
            columns = {row[1] for row in conn.execute("PRAGMA table_info(notes)").fetchall()}
            if "workspace_id" not in columns:
                conn.execute("ALTER TABLE notes ADD COLUMN workspace_id INTEGER")

    def create_workspace(self, name: str, description: str = "") -> Workspace:
        curve = brainpool_p512r1()
        curve.validate()
        assert curve.g.x is not None and curve.g.y is not None
        created_at = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO workspaces (
                    name, description, curve_name, p, a, b, gx, gy, n, h,
                    p_bit_length, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    description,
                    curve.name,
                    hex(curve.p),
                    hex(curve.a),
                    hex(curve.b),
                    hex(curve.g.x),
                    hex(curve.g.y),
                    hex(curve.n),
                    curve.h,
                    curve.p.bit_length(),
                    created_at,
                ),
            )
            return Workspace(
                cursor.lastrowid,
                name,
                description,
                curve.name,
                hex(curve.p),
                hex(curve.a),
                hex(curve.b),
                hex(curve.g.x),
                hex(curve.g.y),
                hex(curve.n),
                curve.h,
                curve.p.bit_length(),
                created_at,
                0,
            )

    def list_workspaces(self) -> list[Workspace]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT w.id, w.name, COALESCE(w.description, ''), w.curve_name,
                       w.p, w.a, w.b, w.gx, w.gy, w.n, w.h, w.p_bit_length,
                       w.created_at, COUNT(notes.id) AS note_count
                FROM workspaces w
                LEFT JOIN notes ON notes.workspace_id = w.id
                GROUP BY w.id
                ORDER BY w.id DESC
                """
            ).fetchall()
        return [self._row_to_workspace(row) for row in rows]

    def get_workspace(self, workspace_id: int) -> Workspace | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT w.id, w.name, COALESCE(w.description, ''), w.curve_name,
                       w.p, w.a, w.b, w.gx, w.gy, w.n, w.h, w.p_bit_length,
                       w.created_at, COUNT(notes.id) AS note_count
                FROM workspaces w
                LEFT JOIN notes ON notes.workspace_id = w.id
                WHERE w.id = ?
                GROUP BY w.id
                """,
                (workspace_id,),
            ).fetchone()
        return self._row_to_workspace(row) if row else None

    def save(self, note: SecureNote) -> SecureNote:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO notes (
                    workspace_id, title, payload_json, signature_json, author_fingerprint,
                    author_public_x, author_public_y, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    note.workspace_id,
                    note.title,
                    json.dumps(note.payload.to_dict()),
                    json.dumps(note.signature.to_dict()),
                    note.author_fingerprint,
                    hex(note.author_public_key.x or 0),
                    hex(note.author_public_key.y or 0),
                    note.timestamp,
                ),
            )
            return SecureNote(
                cursor.lastrowid,
                note.workspace_id,
                note.title,
                note.payload,
                note.signature,
                note.author_fingerprint,
                note.author_public_key,
                note.timestamp,
            )

    def list_notes(self) -> list[SecureNote]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, workspace_id, title, payload_json, signature_json, author_fingerprint,
                       author_public_x, author_public_y, timestamp
                FROM notes ORDER BY id DESC
                """
            ).fetchall()
        return [self._row_to_note(row) for row in rows]

    def list_notes_for_workspace(self, workspace_id: int) -> list[SecureNote]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, workspace_id, title, payload_json, signature_json, author_fingerprint,
                       author_public_x, author_public_y, timestamp
                FROM notes WHERE workspace_id = ? ORDER BY id DESC
                """,
                (workspace_id,),
            ).fetchall()
        return [self._row_to_note(row) for row in rows]

    def get(self, note_id: int) -> SecureNote | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, workspace_id, title, payload_json, signature_json, author_fingerprint,
                       author_public_x, author_public_y, timestamp
                FROM notes WHERE id = ?
                """,
                (note_id,),
            ).fetchone()
        return self._row_to_note(row) if row else None

    def replace_payload(self, note_id: int, payload: ECIESPayload) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE notes SET payload_json = ? WHERE id = ?",
                (json.dumps(payload.to_dict()), note_id),
            )

    def tamper_tag(self, note_id: int, payload: ECIESPayload) -> None:
        self.replace_payload(note_id, payload)

    def _row_to_workspace(self, row: tuple) -> Workspace:
        return Workspace(
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            row[6],
            row[7],
            row[8],
            row[9],
            int(row[10]),
            int(row[11]),
            row[12],
            int(row[13]),
        )

    def _row_to_note(self, row: tuple) -> SecureNote:
        return SecureNote(
            row[0],
            row[1],
            row[2],
            ECIESPayload.from_dict(json.loads(row[3])),
            Signature.from_dict(json.loads(row[4])),
            row[5],
            Point(int(row[6], 16), int(row[7], 16)),
            int(row[8]),
        )

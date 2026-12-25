"""SQLite backed, tamper-evident evidence ledger for RailGuard."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any


DB_PATH = Path(os.environ.get("RAILGUARD_DB_PATH", Path(__file__).with_name("RailGuard.db")))
GENESIS_PREVIOUS_HASH = "0" * 64


def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the ledger and add the optional evidence digest to older databases."""
    with closing(_get_conn()) as conn, conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                officer_id TEXT NOT NULL,
                location TEXT NOT NULL,
                item TEXT NOT NULL,
                confidence REAL NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL,
                image_sha256 TEXT
            )"""
        )
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(blocks)")}
        if "image_sha256" not in columns:
            conn.execute("ALTER TABLE blocks ADD COLUMN image_sha256 TEXT")

        if conn.execute("SELECT COUNT(*) FROM blocks").fetchone()[0] == 0:
            genesis: dict[str, Any] = {
                "timestamp": time.time(),
                "officer_id": "SYSTEM",
                "location": "GENESIS",
                "item": "GENESIS_BLOCK",
                "confidence": 0.0,
                "prev_hash": GENESIS_PREVIOUS_HASH,
                "image_sha256": None,
            }
            genesis["hash"] = _compute_hash(genesis)
            conn.execute(
                """INSERT INTO blocks
                   (timestamp, officer_id, location, item, confidence, prev_hash, hash, image_sha256)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                _values(genesis),
            )


def _values(block: dict[str, Any]) -> tuple[Any, ...]:
    return (
        block["timestamp"],
        block["officer_id"],
        block["location"],
        block["item"],
        block["confidence"],
        block["prev_hash"],
        block["hash"],
        block.get("image_sha256"),
    )


def _compute_hash(block: dict[str, Any]) -> str:
    """Hash block fields in a stable order, preserving compatibility with old rows."""
    payload: dict[str, Any] = {
        "timestamp": block["timestamp"],
        "officer_id": block["officer_id"],
        "location": block["location"],
        "item": block["item"],
        "confidence": block["confidence"],
        "prev_hash": block["prev_hash"],
    }
    # Existing ledgers were hashed before this optional column existed.
    if block.get("image_sha256") is not None:
        payload["image_sha256"] = block["image_sha256"]
    canonical = json.dumps(payload, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_last_block() -> dict[str, Any] | None:
    with closing(_get_conn()) as conn:
        row = conn.execute("SELECT * FROM blocks ORDER BY id DESC LIMIT 1").fetchone()
    return dict(row) if row else None


def add_block(
    officer_id: str,
    location: str,
    item: str,
    confidence: float,
    image_sha256: str | None = None,
) -> dict[str, Any]:
    """Atomically append a scan event so concurrent scans cannot fork the chain."""
    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        previous = conn.execute("SELECT * FROM blocks ORDER BY id DESC LIMIT 1").fetchone()
        if previous is None:
            raise RuntimeError("Ledger has not been initialized")

        block: dict[str, Any] = {
            "timestamp": time.time(),
            "officer_id": officer_id,
            "location": location,
            "item": item,
            "confidence": confidence,
            "prev_hash": previous["hash"],
            "image_sha256": image_sha256,
        }
        block["hash"] = _compute_hash(block)
        cursor = conn.execute(
            """INSERT INTO blocks
               (timestamp, officer_id, location, item, confidence, prev_hash, hash, image_sha256)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            _values(block),
        )
        block["id"] = cursor.lastrowid
        conn.commit()
        return block
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_chain() -> list[dict[str, Any]]:
    with closing(_get_conn()) as conn:
        rows = conn.execute("SELECT * FROM blocks ORDER BY id ASC").fetchall()
    return [dict(row) for row in rows]


def verify_chain() -> dict[str, Any]:
    """Recompute each block hash and verify the genesis anchor and links."""
    chain = get_chain()
    issues: list[str] = []
    for index, block in enumerate(chain):
        if index == 0 and block["prev_hash"] != GENESIS_PREVIOUS_HASH:
            issues.append(f"Block {block['id']}: invalid genesis link")
        if index > 0 and block["prev_hash"] != chain[index - 1]["hash"]:
            issues.append(f"Block {block['id']}: previous hash mismatch")
        if block["hash"] != _compute_hash(block):
            issues.append(f"Block {block['id']}: hash mismatch")

    first_issue = issues[0] if issues else None
    broken_at = None
    if first_issue:
        for block in chain:
            if f"Block {block['id']}:" in first_issue:
                broken_at = block["id"]
                break
    return {
        "valid": not issues,
        "issues": issues,
        "block_count": len(chain),
        "broken_at": broken_at,
        "reason": first_issue.split(": ", 1)[1] if first_issue else None,
    }

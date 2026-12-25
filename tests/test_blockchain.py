import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import blockchain


class BlockchainTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_db_path = blockchain.DB_PATH
        blockchain.DB_PATH = Path(self.temp_dir.name) / "ledger.db"
        blockchain.init_db()

    def tearDown(self):
        blockchain.DB_PATH = self.previous_db_path
        self.temp_dir.cleanup()

    def test_genesis_is_valid(self):
        result = blockchain.verify_chain()
        self.assertTrue(result["valid"])
        self.assertEqual(result["block_count"], 1)
        self.assertEqual(blockchain.get_chain()[0]["prev_hash"], blockchain.GENESIS_PREVIOUS_HASH)

    def test_flagged_scan_stores_image_digest_and_verifies(self):
        digest = hashlib.sha256(b"synthetic scan").hexdigest()
        block = blockchain.add_block("RPF-12", "Platform 4", "knife", 0.91, digest)
        self.assertEqual(block["image_sha256"], digest)
        self.assertEqual(blockchain.get_chain()[-1]["image_sha256"], digest)
        self.assertTrue(blockchain.verify_chain()["valid"])

    def test_tampered_record_fails_verification(self):
        block = blockchain.add_block("RPF-12", "Platform 4", "knife", 0.91)
        with closing(sqlite3.connect(blockchain.DB_PATH)) as conn, conn:
            conn.execute("UPDATE blocks SET item = ? WHERE id = ?", ("edited item", block["id"]))
        result = blockchain.verify_chain()
        self.assertFalse(result["valid"])
        self.assertEqual(result["broken_at"], block["id"])
        self.assertIn("hash mismatch", result["reason"])

    def test_legacy_ledger_migrates_without_invalidating_old_hashes(self):
        old_db = Path(self.temp_dir.name) / "legacy.db"
        timestamp = 1_700_000_000.0
        genesis = {
            "timestamp": timestamp,
            "officer_id": "SYSTEM",
            "location": "GENESIS",
            "item": "GENESIS_BLOCK",
            "confidence": 0.0,
            "prev_hash": blockchain.GENESIS_PREVIOUS_HASH,
        }
        genesis["hash"] = blockchain._compute_hash(genesis)
        with closing(sqlite3.connect(old_db)) as conn, conn:
            conn.execute(
                """CREATE TABLE blocks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    officer_id TEXT NOT NULL,
                    location TEXT NOT NULL,
                    item TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL
                )"""
            )
            conn.execute(
                """INSERT INTO blocks
                   (timestamp, officer_id, location, item, confidence, prev_hash, hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                tuple(genesis[key] for key in ("timestamp", "officer_id", "location", "item", "confidence", "prev_hash", "hash")),
            )

        blockchain.DB_PATH = old_db
        blockchain.init_db()
        self.assertTrue(blockchain.verify_chain()["valid"])
        self.assertIsNone(blockchain.get_chain()[0]["image_sha256"])

    def test_concurrent_appends_keep_a_single_valid_chain(self):
        with ThreadPoolExecutor(max_workers=6) as executor:
            list(
                executor.map(
                    lambda index: blockchain.add_block("RPF-12", "Platform 4", f"item-{index}", 0.8),
                    range(12),
                )
            )
        result = blockchain.verify_chain()
        self.assertTrue(result["valid"], json.dumps(result))
        self.assertEqual(result["block_count"], 13)


if __name__ == "__main__":
    unittest.main()

import importlib.util
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location("backup", Path(__file__).resolve().parents[1] / "scripts/backup.py")
backup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup)


class BackupTests(unittest.TestCase):
    def test_consistent_backup_excludes_v2_sessions_and_preserves_legacy_tables(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.db"
            with sqlite3.connect(source) as db:
                db.executescript(
                    "CREATE TABLE sessions_v2(token_hash TEXT);"
                    "CREATE TABLE rate_events_v2(identity TEXT);"
                    "CREATE TABLE vaults_v2(snapshot BLOB);"
                    "CREATE TABLE vault_revisions_v2(revision TEXT, snapshot BLOB);"
                    "CREATE TABLE sessions(token_hash TEXT);"
                    "CREATE TABLE vaults(snapshot BLOB);"
                )
                db.execute("INSERT INTO sessions_v2 VALUES(?)", ("test-token-hash",))
                db.execute("INSERT INTO rate_events_v2 VALUES(?)", ("test-ip-hash",))
                db.execute("INSERT INTO vaults_v2 VALUES(?)", (b"ciphertext-only",))
                db.execute("INSERT INTO vault_revisions_v2 VALUES(?,?)", ("1", b"checkpoint-only"))
                db.execute("INSERT INTO sessions VALUES(?)", ("legacy-session",))
                db.execute("INSERT INTO vaults VALUES(?)", (b"legacy-v1-data",))
            directory = root / "backups"
            target = backup.backup(source, directory)
            with sqlite3.connect(target) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM sessions_v2").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT count(*) FROM rate_events_v2").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT snapshot FROM vaults_v2").fetchone(), (b"ciphertext-only",))
                self.assertEqual(db.execute("SELECT snapshot FROM vault_revisions_v2").fetchone(), (b"checkpoint-only",))
                self.assertEqual(db.execute("SELECT count(*) FROM sessions").fetchone(), (1,))
                self.assertEqual(db.execute("SELECT snapshot FROM vaults").fetchone(), (b"legacy-v1-data",))
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            expired = directory / "sync-v2-expired.sqlite3"
            expired.write_bytes(b"expired-ciphertext")
            old = time.time() - 7 * 86400
            os.utime(expired, (old, old))
            legacy = directory / "sync-20260901T010000.sqlite3"
            legacy.write_bytes(b"legacy-ciphertext")
            os.utime(legacy, (old, old))
            unrelated = directory / "unrelated.txt"
            unrelated.write_text("keep")
            self.assertEqual(backup.prune(directory, time.time()), 1)
            self.assertFalse(expired.exists())
            self.assertTrue(target.exists())
            self.assertEqual(legacy.read_bytes(), b"legacy-ciphertext")
            self.assertTrue(unrelated.exists())
            with sqlite3.connect(source) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM sessions_v2").fetchone(), (1,))


if __name__ == "__main__":
    unittest.main()

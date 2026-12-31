"""Unit tests that do not need hashcat or hcxpcapngtool."""

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

HOME = tempfile.mkdtemp(prefix="vaultcrack-test-")
os.environ["VAULTCRACK_HOME"] = HOME
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.cleaner import ingest_many
from backend.errors import VaultError
from backend.hashcat_status import parse_status_line
from backend.hashparse import parse_hash_line, score_quality
from backend.paths import UPLOADS, VAULT_DIR, WORDLISTS, ensure_runtime_dirs
from backend.plugins import discover, run_on_captures
from backend.runner import JobRunner
from backend.vault import Vault, utcnow
from backend.wardrive import parse_wardrive_csv

WEAK = "WPA*02*aa*aabbccddeeff*112233445566*54657374*11*22*00"
STRONG = "WPA*02*bb*aabbccddeeff*112233445566*54657374*11*22*02"


class ParseTests(unittest.TestCase):
    def test_quality_prefers_authorized_m2(self):
        self.assertGreater(score_quality("02", "02"), score_quality("02", "00"))
        self.assertGreater(score_quality("02", "00"), score_quality("02", "80"))

    def test_parse_essid_and_mac(self):
        parsed = parse_hash_line(STRONG)
        self.assertEqual(parsed["essid"], "Test")
        self.assertEqual(parsed["bssid"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(parsed["hash_type"], "eapol")
        self.assertEqual(parsed["quality"], 100)

    def test_status_json(self):
        line = '{"status":3,"progress":[25,100],"devices":[{"speed":1500}],"estimated_stop":0}'
        parsed = parse_status_line(line)
        self.assertEqual(parsed["progress"], 25.0)
        self.assertIn("H/s", parsed["speed"])

    def test_wigle_csv(self):
        text = (
            "WigleWifi-1.4,appRelease=1\n"
            "MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type\n"
            "AA:BB:CC:DD:EE:FF,Cafe,WPA2,2024-01-01,6,-40,35.7,51.4,0,10,WIFI\n"
            "bad,row,x,x,x,x,nope,nope,0,0,WIFI\n"
        )
        points, skipped = parse_wardrive_csv(text)
        self.assertEqual(len(points), 1)
        self.assertEqual(points[0]["essid"], "Cafe")
        self.assertEqual(points[0]["bssid"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(skipped, 1)


class VaultTests(unittest.TestCase):
    def setUp(self):
        for folder in (UPLOADS, WORDLISTS, VAULT_DIR):
            if folder.exists():
                shutil.rmtree(folder)
        ensure_runtime_dirs()
        self.vault = Vault()
        self.vault.unlock("correct-horse", create=True)

    def tearDown(self):
        self.vault.lock()

    def test_short_password_rejected(self):
        self.vault.lock()
        os.remove(self.vault.path)
        with self.assertRaises(VaultError):
            self.vault.unlock("short", create=True)

    def test_file_is_not_plaintext_sqlite(self):
        blob = self.vault.path.read_bytes()
        self.assertFalse(blob.startswith(b"SQLite format 3"))
        with self.assertRaises(sqlite3.DatabaseError):
            conn = sqlite3.connect(self.vault.path)
            conn.execute("select count(*) from sqlite_master")

    def test_wrong_password_keeps_data(self):
        self.vault.add_event(None, "manual", "keep me")
        self.vault.lock()
        with self.assertRaises(VaultError) as caught:
            self.vault.unlock("wrong-password-here", create=False)
        self.assertIn("Wrong password", caught.exception.message)
        self.vault.unlock("correct-horse", create=False)
        notes = self.vault.list_events()
        self.assertEqual(notes["rows"][0]["message"], "keep me")

    def test_best_hash_wins(self):
        first = ingest_many(self.vault, [("weak.hc22000", (WEAK + "\n").encode())])
        self.assertEqual(first["results"][0]["outcomes"][0]["action"], "kept")
        second = ingest_many(self.vault, [("strong.hc22000", (STRONG + "\n").encode())])
        self.assertEqual(second["results"][0]["outcomes"][0]["action"], "replaced")
        third = ingest_many(self.vault, [("weak-again.hc22000", (WEAK + "\n").encode())])
        self.assertEqual(third["results"][0]["outcomes"][0]["action"], "skipped")
        row = self.vault.get_capture(first["results"][0]["outcomes"][0]["capture_id"])
        self.assertEqual(row["quality"], 100)
        self.assertTrue(row["hash_line"].startswith("WPA*02*bb*"))

    def test_pcap_without_hcx_is_a_failed_note(self):
        result = ingest_many(self.vault, [("x.pcap", b"\xd4\xc3\xb2\xa1" + b"\x00" * 24)])
        outcome = result["results"][0]["outcomes"][0]
        self.assertEqual(outcome["action"], "failed")
        self.assertIn("hcxpcapngtool", outcome["message"])

    def test_plugin_and_map_link(self):
        ingest_many(self.vault, [("net.hc22000", (STRONG + "\n").encode())])
        names = [item["name"] for item in discover()]
        self.assertIn("example_plugin", names)
        capture = self.vault.list_captures()["rows"][0]
        results = run_on_captures(self.vault, [self.vault.get_capture(capture["id"])])
        self.assertTrue(any(item["ok"] and "Checked Test" in item["result"]["note"] for item in results))
        saved = self.vault.add_points([{
            "bssid": "aa:bb:cc:dd:ee:ff",
            "essid": "Test",
            "lat": 35.7,
            "lon": 51.4,
            "signal": -40,
            "channel": "6",
            "encryption": "WPA2",
        }], "sample.csv")
        self.assertEqual(saved["linked"], 1)
        located = self.vault.get_capture(capture["id"])
        self.assertAlmostEqual(located["lat"], 35.7)

    def test_cracked_list_is_only_recovered(self):
        ingest_many(self.vault, [("net.hc22000", (STRONG + "\n").encode())])
        wordlist = WORDLISTS / "tiny.txt"
        wordlist.write_text("secret-pass\n", encoding="utf-8")
        listed = self.vault.add_wordlist("tiny", str(wordlist), wordlist.stat().st_size, 1)
        capture = self.vault.list_captures()["rows"][0]
        self.assertEqual(self.vault.list_cracked()["total"], 0)
        self.vault.insert_capture(filename="other.pcap", tag="ready", essid="StillLocked", bssid="11:22:33:44:55:66")
        job = self.vault.create_job(capture["id"], listed["id"])
        self.vault.update_job(job["id"], status="cracked", recovered="secret-pass", finished_at=utcnow())
        self.vault.remember_secret(capture["id"], "secret-pass", "tiny")
        self.vault.update_capture(capture["id"], notes="lobby router")
        rows = self.vault.list_cracked()
        self.assertEqual(rows["total"], 1)
        self.assertEqual(len(rows["rows"]), 1)
        self.assertEqual(rows["rows"][0]["essid"], "Test")
        self.assertEqual(rows["rows"][0]["bssid"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(rows["rows"][0]["passphrase"], "secret-pass")
        self.assertEqual(rows["rows"][0]["wordlist"], "tiny")
        self.assertTrue(rows["rows"][0]["cracked_at"])
        self.assertNotIn("hash_line", rows["rows"][0])
        again = self.vault.remember_secret(capture["id"], "different-pass", "other")
        self.assertEqual(again["passphrase"], "secret-pass")
        with self.assertRaises(VaultError):
            self.vault.update_capture(capture["id"], tag="ready")
        parsed = parse_hash_line(STRONG)
        parsed["hash"] = parsed["hash"] + "aa"
        action, replaced = self.vault.keep_best(parsed, "later.hc22000", "/tmp/later", "/tmp/later")
        self.assertEqual(action, "replaced")
        self.assertEqual(replaced["tag"], "cracked")
        self.vault.delete_wordlist(listed["id"])
        kept = self.vault.list_cracked()
        self.assertEqual(kept["rows"][0]["passphrase"], "secret-pass")
        self.assertEqual(kept["rows"][0]["wordlist"], "tiny")
        page = self.vault.list_captures(limit=1, offset=0)
        self.assertGreaterEqual(page["total"], 2)
        self.assertEqual(len(page["rows"]), 1)
        self.assertNotIn("hash_line", page["rows"][0])

    def test_search_export_and_manual_mark(self):
        ingest_many(self.vault, [("net.hc22000", (STRONG + "\n").encode())])
        capture = self.vault.list_captures()["rows"][0]
        self.assertEqual(self.vault.list_captures(since="2099-01-01")["total"], 0)
        with self.assertRaises(VaultError):
            self.vault.list_captures(since="yesterday")
        self.assertGreaterEqual(self.vault.list_events(query="Test")["total"], 1)
        self.vault.remember_secret(capture["id"], "secret-pass", "manual")
        again = self.vault.remember_secret(capture["id"], "other-pass", "manual")
        self.assertEqual(again["passphrase"], "secret-pass")
        matched = self.vault.list_cracked(query="aa:bb")
        self.assertEqual(matched["total"], 1)
        self.assertEqual(self.vault.list_cracked(query="no-such-network")["total"], 0)
        csv_text = self.vault.cracked_csv()
        self.assertTrue(csv_text.startswith("essid,bssid,passphrase,wordlist,date\n"))
        self.assertIn("secret-pass", csv_text)
        meta = json.dumps(self.vault.export_metadata())
        self.assertNotIn("secret-pass", meta)
        self.assertNotIn("WPA*", meta)
        self.assertFalse(json.loads(meta)["includes_secrets"])
        self.assertTrue(self.vault.capture_detail(capture["id"])["capture"]["has_secret"])

    def test_missing_hashcat_marks_the_job_failed(self):
        ingest_many(self.vault, [("net.hc22000", (STRONG + "\n").encode())])
        wordlist = WORDLISTS / "tiny.txt"
        wordlist.write_text("password\n", encoding="utf-8")
        listed = self.vault.add_wordlist("tiny", str(wordlist), wordlist.stat().st_size, 1)
        capture = self.vault.list_captures()["rows"][0]
        runner = JobRunner(self.vault)
        runner.attach()
        try:
            runner.enqueue(capture["id"], listed["id"])
            status = ""
            for _ in range(50):
                job = self.vault.list_jobs()["rows"][0]
                status = job["status"]
                if status in {"failed", "cracked", "exhausted"}:
                    break
                time.sleep(0.05)
            self.assertEqual(status, "failed")
            self.assertIn("hashcat", job["error"])
        finally:
            runner.detach()


if __name__ == "__main__":
    unittest.main()

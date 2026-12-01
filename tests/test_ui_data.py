import os
import sqlite3
import sys
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import audit
import chain
import drift
import storage
import ui_data
from test_chain import scan as chained_scan
from test_banner import FakeServer
from test_drift import make_scan
from test_migration import make_legacy_db, make_v2_db


def make_db(path, scans=2):
    db = storage.connect(path)
    for i in range(scans):
        storage.save_scan(db, chained_scan(started=f"2026-11-0{i + 1}T10:00:00+00:00"))
    db.close()


class TestOpenReadonly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = os.path.join(self.tmp.name, "portwatch.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_good_database_opens_and_cannot_be_written(self):
        make_db(self.path)
        conn, problem = ui_data.open_readonly(self.path)
        self.assertIsNone(problem)
        self.assertEqual(len(storage.list_scans(conn)), 2)
        with self.assertRaises(sqlite3.OperationalError):
            conn.execute("UPDATE scans SET target = 'changed'")
        with self.assertRaises(sqlite3.OperationalError):
            conn.execute("DELETE FROM port_results")
        conn.close()

    def test_a_missing_database_is_reported_and_not_created(self):
        conn, problem = ui_data.open_readonly(self.path)
        self.assertIsNone(conn)
        self.assertIn("No database found", problem)
        self.assertFalse(os.path.exists(self.path))  # a read-only view must not create files

    def test_an_old_database_is_not_upgraded_by_looking_at_it(self):
        make_v2_db(self.path)
        before = Path(self.path).read_bytes()
        conn, problem = ui_data.open_readonly(self.path)
        self.assertIsNone(conn)
        self.assertIn("python storage.py", problem)
        self.assertEqual(Path(self.path).read_bytes(), before)       # file untouched
        self.assertEqual(os.listdir(self.tmp.name), ["portwatch.db"])  # and no backup was made

    def test_a_very_old_database_is_also_left_alone(self):
        make_legacy_db(self.path)
        conn, problem = ui_data.open_readonly(self.path)
        self.assertIsNone(conn)
        self.assertIn("older layout", problem)

    def test_a_database_from_a_newer_version_is_refused(self):
        make_db(self.path, scans=1)
        raw = sqlite3.connect(self.path)
        raw.execute("PRAGMA user_version = 99")
        raw.commit()
        raw.close()
        conn, problem = ui_data.open_readonly(self.path)
        self.assertIsNone(conn)
        self.assertIn("newer version", problem)

    def test_something_that_is_not_a_portwatch_database(self):
        raw = sqlite3.connect(self.path)
        raw.execute("CREATE TABLE other (x)")
        raw.commit()
        raw.close()
        conn, problem = ui_data.open_readonly(self.path)
        self.assertIsNone(conn)
        self.assertIn("not a PortWatch database", problem)

    def test_a_file_that_is_not_a_database_at_all(self):
        with open(self.path, "w") as f:
            f.write("this is just text, not a database " * 50)
        conn, problem = ui_data.open_readonly(self.path)
        self.assertIsNone(conn)
        self.assertTrue(problem)

    def test_a_path_with_spaces_and_odd_characters(self):
        odd = os.path.join(self.tmp.name, "my scans #1 (copy)")
        os.makedirs(odd)
        path = os.path.join(odd, "portwatch.db")
        make_db(path, scans=1)
        conn, problem = ui_data.open_readonly(path)
        self.assertIsNone(problem)
        conn.close()

    def test_the_database_path_can_be_overridden(self):
        old = os.environ.get(ui_data.ENV_DB)
        try:
            os.environ[ui_data.ENV_DB] = "/somewhere/else.db"
            self.assertEqual(ui_data.db_path(), "/somewhere/else.db")
            del os.environ[ui_data.ENV_DB]
            self.assertEqual(ui_data.db_path(), storage.DEFAULT_DB)
        finally:
            if old is not None:
                os.environ[ui_data.ENV_DB] = old


class TestNetworkExposure(unittest.TestCase):
    def test_only_loopback_addresses_count_as_private(self):
        for private in ("localhost", "127.0.0.1", "::1"):
            self.assertFalse(ui_data.is_network_exposed(private), private)

    def test_unset_or_open_addresses_count_as_exposed(self):
        for exposed in (None, "", "0.0.0.0", "::", "192.168.1.20"):
            self.assertTrue(ui_data.is_network_exposed(exposed), exposed)


class TestDriftHelpers(unittest.TestCase):
    def listed(self, *pairs):
        """Build storage.list_scans()-style entries, newest first, from (id, address) pairs."""
        return [{"id": i, "resolved_ip": ip} for i, ip in pairs]

    def test_default_pair_prefers_an_earlier_scan_of_the_same_address(self):
        scans = self.listed((5, "10.0.0.1"), (4, "10.0.0.2"), (3, "10.0.0.1"), (2, "10.0.0.2"))
        self.assertEqual(ui_data.default_pair(scans), (3, 5))

    def test_default_pair_falls_back_to_the_second_newest(self):
        scans = self.listed((3, "10.0.0.1"), (2, "10.0.0.2"), (1, "10.0.0.3"))
        self.assertEqual(ui_data.default_pair(scans), (2, 3))

    def test_default_pair_needs_two_scans(self):
        self.assertIsNone(ui_data.default_pair([]))
        self.assertIsNone(ui_data.default_pair(self.listed((1, "10.0.0.1"))))

    def test_headlines_cover_the_four_outcomes(self):
        clean = drift.compare_scans(make_scan(1), make_scan(2))
        self.assertEqual(ui_data.drift_headline(clean)[0], "success")

        opened = drift.compare_scans(make_scan(1), make_scan(2, open_ports={405: ("ssh", "x", "high")}))
        self.assertEqual(ui_data.drift_headline(opened), ("warning", "Drift detected between these two scans."))

        rules = drift.compare_scans(make_scan(1, open_ports={405: ("unknown", "", "unknown")}, rules_version=None),
                                    make_scan(2, open_ports={405: ("ssh", "", "low")}))
        level, text = ui_data.drift_headline(rules)
        self.assertEqual(level, "info")
        self.assertIn("identification rules", text)

        blocked = drift.compare_scans(make_scan(1, ip="10.0.0.1"), make_scan(2, ip="10.0.0.2"))
        self.assertEqual(ui_data.drift_headline(blocked), ("warning", "These scans were not compared."))

    def test_counts_and_tables(self):
        a = make_scan(1, open_ports={402: ("http", "SimpleHTTP/0.6", "high"), 405: ("ssh", "OpenSSH_9.6", "high")},
                      states={409: "NO_RESPONSE"})
        b = make_scan(2, open_ports={405: ("telnet", "", "high"), 407: ("ftp", "", "high")})
        result = drift.compare_scans(a, b)
        counts = ui_data.drift_counts(result)
        self.assertEqual((counts["Newly opened"], counts["Newly closed"], counts["Service changes"],
                          counts["Severity changes"], counts["Not compared"]), (1, 1, 1, 1, 1))
        tables = ui_data.drift_tables(result)
        self.assertEqual(tables["Newly opened ports"][0]["Port"], 407)
        self.assertEqual(tables["Newly closed ports"][0]["Port"], 402)
        change = tables["Service changes"][0]
        self.assertEqual((change["Before"], change["After"], change["Why"]),
                         ("ssh (OpenSSH_9.6)", "telnet", "changed on the target"))
        self.assertEqual(tables["Severity changes"][0]["After"], "Critical")
        self.assertEqual(tables["Not compared (no definite answer in one scan)"][0],
                         {"Port": 409, "Older scan": "NO_RESPONSE", "Newer scan": "CLOSED"})

    def test_untrusted_product_text_is_passed_through_unchanged(self):
        hostile = "<b>x</b> [link](http://evil.example)"
        result = drift.compare_scans(make_scan(1), make_scan(2, open_ports={405: ("http", hostile, "high")}))
        self.assertEqual(ui_data.drift_tables(result)["Newly opened ports"][0]["Product"], hostile)

    def test_rules_differences_are_labelled_in_the_tables(self):
        result = drift.compare_scans(make_scan(1, open_ports={405: ("unknown", "", "unknown")}, rules_version=None),
                                     make_scan(2, open_ports={405: ("ssh", "", "low")}))
        tables = ui_data.drift_tables(result)
        self.assertEqual(tables["Service changes"][0]["Why"], "identification rules differ")
        self.assertEqual(tables["Severity changes"][0]["Why"], "identification rules differ")


class TestNewScanHelpers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = os.path.join(self.tmp.name, "portwatch.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_good_request_is_resolved(self):
        resolved, problem = ui_data.check_request("127.0.0.1", 1, 10, 3.0, "auto")
        self.assertIsNone(problem)
        self.assertEqual((resolved["address"], resolved["version"]), ("127.0.0.1", 4))

    def test_each_kind_of_bad_request_is_refused_with_a_reason(self):
        bad = [("127.0.0.1", 10, 1, 3.0, "auto"),       # end before start
               ("127.0.0.1", 0, 10, 3.0, "auto"),        # port out of range
               ("127.0.0.1", 1, 10, 0.0, "auto"),        # timeout too small
               ("127.0.0.1", 1, 10, 99.0, "auto"),       # timeout too large
               ("127.0.0.1", 1, 20000, 3.0, "auto"),     # too many ports
               ("   ", 1, 10, 3.0, "auto"),              # no target
               ("127.0.0.1", 1, 10, 3.0, "5")]           # not an IP version
        for args in bad:
            resolved, problem = ui_data.check_request(*args)
            self.assertIsNone(resolved, args)
            self.assertTrue(problem, args)

    def test_an_unresolvable_name_is_reported_with_the_name(self):
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror):
            resolved, problem = ui_data.check_request("nothing.invalid", 1, 10, 3.0, "auto")
        self.assertIsNone(resolved)
        self.assertIn("nothing.invalid", problem)

    def test_worst_case_time_estimate(self):
        self.assertEqual(ui_data.estimate_seconds(1, 100, 2.0, workers=50), 4)
        self.assertEqual(ui_data.estimate_seconds(1, 1024, 3.0), 63)      # 21 batches of 50 ports
        self.assertEqual(ui_data.estimate_seconds(80, 80, 1.5), 2)

    def test_run_scan_scans_the_confirmed_address_and_keeps_the_record(self):
        server = FakeServer(greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
        resolved = {"address": "127.0.0.1", "version": 4, "all": ["127.0.0.1"]}
        record = audit.acknowledgment_record()
        try:
            with mock.patch("scanner.resolve_target", side_effect=AssertionError("looked up again")):
                result = ui_data.run_scan("some-name.test", server.port, server.port, 2.0, "auto",
                                          resolved, record)
        finally:
            server.stop()
        self.assertEqual(result["resolved_ip"], "127.0.0.1")
        self.assertEqual(result["acknowledgment"], record)
        entry = result["results"][0]
        self.assertEqual(entry["state"], "OPEN")
        self.assertEqual(entry["service_info"]["service"], "ssh")
        self.assertTrue(result["config"]["banner_grabbing"])

    def test_can_save_rules(self):
        self.assertEqual(ui_data.can_save(self.path), (True, None))              # missing: will be created
        make_db(self.path, scans=1)
        self.assertEqual(ui_data.can_save(self.path), (True, None))              # a current database
        os.remove(self.path)
        make_v2_db(self.path)
        ok, problem = ui_data.can_save(self.path)                                # an old one
        self.assertFalse(ok)
        self.assertIn("python storage.py", problem)
        self.assertFalse(ui_data.can_save(self.tmp.name)[0])                     # a folder
        text_file = os.path.join(self.tmp.name, "notes.db")
        Path(text_file).write_text("not a database " * 100)
        self.assertFalse(ui_data.can_save(text_file)[0])

    def test_saving_creates_the_database_and_chains_each_scan(self):
        first_id, first_fp = ui_data.save_scan_result(self.path, chained_scan())
        second_id, second_fp = ui_data.save_scan_result(self.path, chained_scan())
        self.assertEqual((first_id, second_id), (1, 2))
        self.assertRegex(first_fp, r"^[0-9a-f]{64}$")
        self.assertNotEqual(first_fp, second_fp)
        db = storage.connect(self.path)
        result = chain.verify(db)
        self.assertTrue(result["ok"])
        self.assertEqual(result["verified"], 2)
        self.assertEqual(result["latest_hash"], second_fp)
        db.close()

    def test_saving_never_touches_an_old_database(self):
        make_v2_db(self.path)
        before = Path(self.path).read_bytes()
        with self.assertRaises(ValueError):
            ui_data.save_scan_result(self.path, chained_scan())
        self.assertEqual(Path(self.path).read_bytes(), before)
        self.assertEqual(os.listdir(self.tmp.name), ["portwatch.db"])             # no backup either

    def test_saving_to_a_folder_that_does_not_exist_is_a_clear_error(self):
        with self.assertRaises(ValueError):
            ui_data.save_scan_result(os.path.join(self.tmp.name, "no_such_folder", "x.db"), chained_scan())

    def test_the_fingerprint_message_never_repeats_what_was_typed(self):
        level, text = ui_data.anchor_message(None)
        self.assertEqual(level, "error")
        level, text = ui_data.anchor_message(3)
        self.assertEqual(level, "success")
        self.assertIn("#3", text)


class TestTablesAndLabels(unittest.TestCase):
    def setUp(self):
        self.db = storage.connect(":memory:")
        self.ids = [storage.save_scan(self.db, chained_scan(started=f"2026-11-0{i + 1}T10:00:00+00:00"))
                    for i in range(3)]

    def tearDown(self):
        self.db.close()

    def test_history_rows_are_newest_first_with_labels(self):
        rows = ui_data.scan_rows(self.db)
        self.assertEqual([r["ID"] for r in rows], [3, 2, 1])
        self.assertEqual(rows[0]["History"], "verified")
        self.assertEqual(rows[0]["Authorization"], "recorded")
        self.assertEqual(rows[0]["Started"], "2026-11-03 10:00 UTC")
        self.assertEqual(rows[0]["Ports"], "7999-8001")

    def test_a_broken_scan_is_labelled_loudly(self):
        self.db.execute("UPDATE scans SET target='x' WHERE id=2")
        self.db.commit()
        history = {r["ID"]: r["History"] for r in ui_data.scan_rows(self.db)}
        self.assertEqual(history[2], "BROKEN")
        self.assertEqual(history[1], "verified")

    def test_a_scan_without_a_fingerprint_after_chained_ones_is_flagged(self):
        self.db.execute("INSERT INTO scans (target, resolved_ip, started_at, finished_at, config_json) "
                        "VALUES ('old','127.0.0.1','2026-10-01T10:00:00+00:00','t','{\"start_port\":1,\"end_port\":2}')")
        self.db.commit()
        row = ui_data.scan_rows(self.db, chain.verify(self.db)["scans"])[0]
        self.assertEqual(row["Authorization"], "pre-audit")
        # A scan with no fingerprint that appears AFTER chained scans is a red flag: either
        # a fingerprint was stripped or a scan was slipped in outside PortWatch.
        self.assertEqual(row["History"], "BROKEN")

    def test_scan_label_is_one_readable_line(self):
        label = ui_data.scan_label(storage.list_scans(self.db)[0])
        self.assertIn("#3", label)
        self.assertIn("localhost", label)
        self.assertIn("2026-11-03 10:00 UTC", label)

    def test_format_time_copes_with_bad_input(self):
        self.assertEqual(ui_data.format_time("2026-11-22T06:44:21.720409+00:00"), "2026-11-22 06:44 UTC")
        self.assertEqual(ui_data.format_time("garbage"), "garbage")
        self.assertEqual(ui_data.format_time(None), "None")

    def test_verification_messages(self):
        level, text = ui_data.verification_message(chain.verify(self.db))
        self.assertEqual(level, "success")
        self.assertIn("3 scan(s) verified", text)

        self.db.execute("UPDATE scans SET target='x' WHERE id=2")
        self.db.commit()
        level, text = ui_data.verification_message(chain.verify(self.db))
        self.assertEqual(level, "error")
        self.assertIn("scan #2", text)

        level, text = ui_data.verification_message(chain.verify(storage.connect(":memory:")))
        self.assertEqual(level, "info")

    def test_only_pre_chain_scans_means_nothing_to_verify(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            path = os.path.join(tmp, "portwatch.db")
            make_v2_db(path)
            db = storage.connect(path)
            level, text = ui_data.verification_message(chain.verify(db))
            self.assertEqual(level, "info")
            self.assertIn("none can be verified", text)
            db.close()


class TestScanView(unittest.TestCase):
    def setUp(self):
        self.db = storage.connect(":memory:")
        scan = chained_scan()
        scan["results"][1]["banner"] = "<script>alert(1)</script> ![x](http://evil.example/x.png)"
        scan["config"]["ip_version"] = 4
        scan["config"]["resolved_addresses"] = ["127.0.0.1", "::1"]
        scan["results"].append({"port": 9000, "state": "NO_RESPONSE", "detail": "no reply within 3.0s"})
        scan["config"]["end_port"] = 9000
        self.sid = storage.save_scan(self.db, scan)
        self.scan = storage.load_scan(self.db, self.sid)

    def tearDown(self):
        self.db.close()

    def test_everything_the_page_needs_is_in_the_view(self):
        view = ui_data.scan_view(self.scan)
        self.assertEqual(view["counts"]["OPEN"], 1)
        self.assertEqual(view["counts"]["NO_RESPONSE"], 1)
        self.assertEqual(view["findings"][0]["Port"], 8000)
        self.assertEqual(view["findings"][0]["Severity"], "Medium")
        self.assertEqual(view["assessment"]["verdict"], "LOW EXPOSURE")
        self.assertEqual(view["unchecked"], [{"Port": 9000, "State": "NO_RESPONSE", "Detail": "no reply within 3.0s"}])

    def test_facts_show_the_address_family_other_addresses_and_authorization(self):
        facts = dict(ui_data.describe_scan(self.scan))
        self.assertEqual(facts["Address scanned"], "127.0.0.1 (IPv4)")
        self.assertEqual(facts["Also resolves to (not scanned)"], "::1")
        self.assertIn("confirmed by ADMIN", facts["Authorization"])
        self.assertEqual(facts["Identification rules"], "2")

    def test_a_pre_audit_scan_says_so(self):
        scan = dict(self.scan, acknowledgment=None)
        facts = dict(ui_data.describe_scan(scan))
        self.assertIn("pre-audit", facts["Authorization"])

    def test_banner_text_is_returned_unchanged_for_safe_display(self):
        # The data layer must not "fix" or interpret untrusted text; the page shows it in st.code.
        self.assertEqual(ui_data.banner_rows(self.scan),
                         [(8000, "<script>alert(1)</script> ![x](http://evil.example/x.png)")])

    def test_a_scan_with_no_open_ports_has_an_empty_findings_table(self):
        empty = chained_scan()
        empty["results"] = [{"port": p, "state": "CLOSED", "detail": ""} for p in (7999, 8000, 8001)]
        sid = storage.save_scan(self.db, empty)
        view = ui_data.scan_view(storage.load_scan(self.db, sid))
        self.assertEqual(view["findings"], [])
        self.assertEqual(view["banners"], [])
        self.assertEqual(view["assessment"]["verdict"], "NO EXPOSURE FOUND")


if __name__ == "__main__":
    unittest.main()

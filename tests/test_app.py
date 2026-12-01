import importlib.util
import os
import sys
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import chain
import storage
import ui_data
from test_banner import FakeServer
from test_chain import scan as chained_scan
from test_migration import make_v2_db

HAS_STREAMLIT = importlib.util.find_spec("streamlit") is not None
APP = str(ROOT / "app.py")

HOSTILE_BANNER = "<script>alert(1)</script> ![x](http://evil.example/x.png) [click](http://evil.example)"


@unittest.skipUnless(HAS_STREAMLIT, "Streamlit is not installed (python -m pip install -r requirements-ui.txt)")
class TestApp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = os.path.join(self.tmp.name, "portwatch.db")
        self._old_env = os.environ.get(ui_data.ENV_DB)
        os.environ[ui_data.ENV_DB] = self.path

    def tearDown(self):
        if self._old_env is None:
            os.environ.pop(ui_data.ENV_DB, None)
        else:
            os.environ[ui_data.ENV_DB] = self._old_env
        self.tmp.cleanup()

    def fill(self, scans=2, banner=None):
        db = storage.connect(self.path)
        for i in range(scans):
            s = chained_scan(started=f"2026-11-0{i + 1}T10:00:00+00:00")
            if banner and i == scans - 1:
                for r in s["results"]:
                    if r["state"] == "OPEN":
                        r["banner"] = banner
            storage.save_scan(db, s)
        db.close()

    def start(self):
        from streamlit.testing.v1 import AppTest
        at = AppTest.from_file(APP, default_timeout=60)
        return at.run()

    def go_to(self, at, page):
        at.sidebar.radio[0].set_value(page).run()
        return at

    def test_history_page_shows_the_scans_and_a_passing_history(self):
        self.fill()
        at = self.start()
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("History verification passed" in s.value for s in at.success))
        self.assertEqual(len(at.dataframe), 1)
        frame = at.dataframe[0].value
        self.assertEqual(list(frame["ID"]), [2, 1])
        self.assertEqual(list(frame["History"]), ["verified", "verified"])

    def test_results_page_shows_the_newest_scan_first(self):
        self.fill()
        at = self.go_to(self.start(), "Results")
        self.assertEqual(list(at.exception), [])
        self.assertEqual(at.selectbox[0].value, 2)
        metrics = {m.label: m.value for m in at.metric}
        self.assertEqual(metrics["Open"], "1")
        self.assertEqual(metrics["Closed"], "2")
        self.assertEqual(metrics["Exposure score"], "1.0")
        self.assertTrue(any("LOW EXPOSURE" in s.value for s in at.subheader))
        self.assertTrue(any("passed history verification" in s.value for s in at.success))
        findings = at.dataframe[0].value
        self.assertEqual(list(findings["Port"]), [8000])
        self.assertEqual(list(findings["Service"]), ["http"])

    def test_another_scan_can_be_chosen(self):
        self.fill(scans=3)
        at = self.go_to(self.start(), "Results")
        at.selectbox[0].select(1).run()
        self.assertEqual(list(at.exception), [])
        self.assertEqual(at.selectbox[0].value, 1)

    def test_untrusted_banner_text_is_never_rendered_as_markdown_or_html(self):
        self.fill(banner=HOSTILE_BANNER)
        at = self.go_to(self.start(), "Results")
        self.assertEqual(list(at.exception), [])
        self.assertIn(HOSTILE_BANNER, [c.value for c in at.code])        # shown as plain code text
        for element in list(at.markdown) + list(at.caption) + list(at.subheader):
            self.assertNotIn("evil.example", element.value)               # never reaches markdown
            self.assertNotIn("<script>", element.value)

    def test_a_missing_database_is_explained_and_not_created(self):
        at = self.start()
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No database found" in e.value for e in at.error))
        self.assertEqual(len(at.dataframe), 0)
        self.assertFalse(os.path.exists(self.path))

    def test_an_empty_database_says_there_are_no_scans(self):
        storage.connect(self.path).close()
        at = self.start()
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No saved scans" in i.value for i in at.info))
        at = self.go_to(at, "Results")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No saved scans" in i.value for i in at.info))

    def test_an_old_database_is_not_upgraded_by_viewing_it(self):
        make_v2_db(self.path)
        before = Path(self.path).read_bytes()
        at = self.start()
        self.assertTrue(any("python storage.py" in e.value for e in at.error))
        self.assertEqual(Path(self.path).read_bytes(), before)
        self.assertEqual(os.listdir(self.tmp.name), ["portwatch.db"])

    def test_viewing_never_changes_the_database(self):
        self.fill()
        before = Path(self.path).read_bytes()
        at = self.start()
        at = self.go_to(at, "Results")
        self.go_to(at, "History")
        self.assertEqual(Path(self.path).read_bytes(), before)

    def test_a_tampered_history_is_called_out_on_both_pages(self):
        self.fill(scans=3)
        import sqlite3
        raw = sqlite3.connect(self.path)
        raw.execute("UPDATE port_results SET state='CLOSED' WHERE scan_id=2 AND state='OPEN'")
        raw.commit()
        raw.close()
        at = self.start()
        self.assertTrue(any("FAILED" in e.value and "scan #2" in e.value for e in at.error))
        self.assertIn("BROKEN", list(at.dataframe[0].value["History"]))
        at = self.go_to(at, "Results")
        at.selectbox[0].select(2).run()
        self.assertTrue(any("FAILED history verification" in e.value for e in at.error))


    # ---------- Drift page ----------

    def save(self, *scans):
        db = storage.connect(self.path)
        for s in scans:
            storage.save_scan(db, s)
        db.close()

    def metrics(self, at):
        return {m.label: m.value for m in at.metric}

    def test_drift_needs_two_scans(self):
        self.fill(scans=1)
        at = self.go_to(self.start(), "Drift")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("at least two" in i.value for i in at.info))

    def test_two_identical_scans_show_no_drift(self):
        self.fill(scans=2)
        at = self.go_to(self.start(), "Drift")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No drift" in s.value for s in at.success))
        self.assertEqual(self.metrics(at)["Compared"], "3")
        self.assertEqual(self.metrics(at)["Newly opened"], "0")
        self.assertEqual((at.selectbox[0].value, at.selectbox[1].value), (1, 2))  # older, newer

    def test_a_newly_opened_and_a_newly_closed_port_are_reported(self):
        self.save(chained_scan(open_port=8000, started="2026-11-01T10:00:00+00:00"),
                  chained_scan(open_port=8001, started="2026-11-02T10:00:00+00:00"))
        at = self.go_to(self.start(), "Drift")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("Drift detected" in w.value for w in at.warning))
        self.assertEqual((self.metrics(at)["Newly opened"], self.metrics(at)["Newly closed"]), ("1", "1"))
        ports = sorted(int(p) for frame in (d.value for d in at.dataframe) for p in frame["Port"])
        self.assertEqual(ports, [8000, 8001])

    def test_different_addresses_wait_for_an_explicit_override(self):
        self.save(chained_scan(ip="10.0.0.1", started="2026-11-01T10:00:00+00:00"),
                  chained_scan(ip="10.0.0.2", started="2026-11-02T10:00:00+00:00"))
        at = self.go_to(self.start(), "Drift")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("different addresses" in w.value for w in at.warning))
        self.assertTrue(any("10.0.0.1" in t.value and "10.0.0.2" in t.value for t in at.text))
        self.assertEqual(len(at.metric), 0)                       # nothing was compared
        at.checkbox[0].check().run()
        self.assertGreater(len(at.metric), 0)                     # compared on request
        self.assertTrue(any("on request" in t.value for t in at.text))

    def test_choosing_the_same_scan_twice_is_refused(self):
        self.fill(scans=2)
        at = self.go_to(self.start(), "Drift")
        at.selectbox[1].select(1).run()
        self.assertTrue(any("two different scans" in i.value for i in at.info))
        self.assertEqual(len(at.metric), 0)

    def test_scans_with_non_overlapping_ports_are_explained(self):
        other = chained_scan(started="2026-11-02T10:00:00+00:00")
        other["config"].update(start_port=9000, end_port=9001)
        other["results"] = [{"port": 9000, "state": "CLOSED", "detail": ""},
                            {"port": 9001, "state": "CLOSED", "detail": ""}]
        self.save(chained_scan(started="2026-11-01T10:00:00+00:00"), other)
        at = self.go_to(self.start(), "Drift")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("not compared" in w.value for w in at.warning))
        self.assertTrue(any("do not overlap" in t.value for t in at.text))

    def test_untrusted_target_names_never_reach_markdown(self):
        hostile = "[click](http://evil.example) *bold* <b>x</b>"
        self.save(chained_scan(target="localhost", started="2026-11-01T10:00:00+00:00"),
                  chained_scan(target=hostile, started="2026-11-02T10:00:00+00:00"))
        at = self.go_to(self.start(), "Drift")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any(hostile in t.value for t in at.text))            # shown as plain text
        interpreted = (list(at.markdown) + list(at.warning) + list(at.info) + list(at.success)
                       + list(at.error) + list(at.caption) + list(at.subheader))
        for element in interpreted:
            self.assertNotIn("evil.example", element.value)

    def test_differing_rules_are_labelled_not_reported_as_a_change_on_the_target(self):
        old = chained_scan(started="2026-11-01T10:00:00+00:00")
        old["config"].pop("rules_version")
        info = [r for r in old["results"] if r["state"] == "OPEN"][0]["service_info"]
        info.update(service="unknown", product="", confidence="unknown")
        self.save(old, chained_scan(started="2026-11-02T10:00:00+00:00"))
        at = self.go_to(self.start(), "Drift")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("No change in port states" in i.value for i in at.info))
        self.assertFalse(any("Drift detected" in w.value for w in at.warning))
        whys = [w for frame in (d.value for d in at.dataframe) if "Why" in frame.columns for w in frame["Why"]]
        self.assertIn("identification rules differ", whys)

    def test_a_failed_history_check_shows_up_in_the_drift_warnings(self):
        self.fill(scans=3)
        import sqlite3
        raw = sqlite3.connect(self.path)
        raw.execute("UPDATE port_results SET state='CLOSED' WHERE scan_id=2 AND state='OPEN'")
        raw.commit()
        raw.close()
        at = self.go_to(self.start(), "Drift")                  # defaults to scans 2 and 3
        self.assertTrue(any("FAILED history verification" in t.value and "#2" in t.value for t in at.text))


    # ---------- History: fingerprint ----------

    def test_history_shows_the_latest_fingerprint_and_checks_a_kept_one(self):
        self.fill(scans=2)
        db = storage.connect(self.path)
        latest = chain.verify(db)["latest_hash"]
        first = db.execute("SELECT record_hash FROM scans WHERE id = 1").fetchone()[0]
        db.close()
        at = self.start()
        self.assertIn(latest, [c.value for c in at.code])
        at.text_input(key="anchor_input").set_value(first).run()
        self.assertTrue(any("belongs to scan #1" in s.value for s in at.success))
        at.text_input(key="anchor_input").set_value("0" * 64).run()
        self.assertTrue(any("No scan in this database" in e.value for e in at.error))

    def test_a_typed_fingerprint_is_never_repeated_as_markdown(self):
        self.fill(scans=2)
        hostile = "[x](http://evil.example) <b>y</b>"
        at = self.start()
        at.text_input(key="anchor_input").set_value(hostile).run()
        self.assertEqual(list(at.exception), [])
        for element in list(at.markdown) + list(at.error) + list(at.success) + list(at.warning) + list(at.info):
            self.assertNotIn("evil.example", element.value)

    # ---------- New Scan page ----------

    def new_scan_form(self, port, **overrides):
        """Open the New Scan page and fill the form for a single local port."""
        at = self.go_to(self.start(), "New Scan")
        values = {"ns_target": "127.0.0.1", "ns_start": port, "ns_end": port, "ns_timeout": 2.0}
        values.update(overrides)
        at.text_input(key="ns_target").set_value(values["ns_target"])
        for key in ("ns_start", "ns_end", "ns_timeout"):
            at.number_input(key=key).set_value(values[key])
        return at.run()

    def scan_through_the_page(self, port, save):
        """Check, confirm, scan and optionally save, the way a person would. Returns the page."""
        at = self.new_scan_form(port)
        at.button(key="ns_check").click().run()
        at.checkbox[0].check().run()
        at.button(key="ns_run").click().run()
        if save:
            at.button(key="ns_save").click().run()
        return at

    def buttons(self, at, key):
        return [b for b in at.button if b.key == key]

    def test_a_scan_needs_the_confirmation_and_is_saved_only_when_asked(self):
        server = FakeServer(greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
        try:
            at = self.new_scan_form(server.port)
            self.assertEqual(self.buttons(at, "ns_run"), [])                  # nothing to run yet
            at.button(key="ns_check").click().run()
            self.assertEqual(list(at.exception), [])
            self.assertTrue(any("resolves to 127.0.0.1" in t.value for t in at.text))
            self.assertIn("127.0.0.1", at.checkbox[0].label)                  # permission for THAT address
            self.assertTrue(at.button(key="ns_run").disabled)                 # not until the box is ticked
            at.checkbox[0].check().run()
            self.assertFalse(at.button(key="ns_run").disabled)
            at.button(key="ns_run").click().run()
            self.assertEqual(list(at.exception), [])
            self.assertTrue(any("not been saved yet" in s.value for s in at.success))
            self.assertEqual(self.metrics(at)["Open"], "1")
            self.assertFalse(os.path.exists(self.path))                       # scanned, but nothing saved
            at.button(key="ns_save").click().run()
            self.assertEqual(list(at.exception), [])
            self.assertTrue(any("Saved as scan #1" in s.value for s in at.success))
        finally:
            server.stop()
        db = storage.connect(self.path)
        saved = storage.load_scan(db, 1)
        self.assertEqual(saved["acknowledgment"]["text_version"], "1")        # the confirmation was recorded
        self.assertTrue(saved["acknowledgment"]["operator"])
        self.assertEqual(saved["results"][0]["service_info"]["service"], "ssh")
        self.assertTrue(chain.verify(db)["ok"])
        db.close()

    def test_scans_saved_from_the_page_extend_the_same_chain(self):
        server = FakeServer(greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
        try:
            self.scan_through_the_page(server.port, save=True)
            self.scan_through_the_page(server.port, save=True)                 # a second browser session
        finally:
            server.stop()
        db = storage.connect(self.path)
        result = chain.verify(db)
        self.assertEqual((result["total"], result["verified"], result["ok"]), (2, 2, True))
        db.close()

    def test_changing_the_settings_cancels_the_confirmation(self):
        server = FakeServer(greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
        try:
            at = self.new_scan_form(server.port)
            at.button(key="ns_check").click().run()
            self.assertEqual(len(at.checkbox), 1)
            at.number_input(key="ns_start").set_value(server.port - 1).run()
            self.assertTrue(any("settings changed" in i.value for i in at.info))
            self.assertEqual(len(at.checkbox), 0)
            self.assertEqual(self.buttons(at, "ns_run"), [])
        finally:
            server.stop()

    def test_a_new_check_needs_a_new_confirmation(self):
        server = FakeServer(greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
        try:
            at = self.new_scan_form(server.port)
            at.button(key="ns_check").click().run()
            at.checkbox[0].check().run()
            self.assertFalse(at.button(key="ns_run").disabled)
            at.button(key="ns_check").click().run()                            # checking again resets it
            self.assertFalse(at.checkbox[0].value)
            self.assertTrue(at.button(key="ns_run").disabled)
        finally:
            server.stop()

    def test_a_bad_request_is_explained_and_cannot_be_confirmed(self):
        at = self.new_scan_form(5000, ns_start=100, ns_end=50)
        at.button(key="ns_check").click().run()
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("cannot be run" in e.value for e in at.error))
        self.assertTrue(any("End port must be" in t.value for t in at.text))
        self.assertEqual(len(at.checkbox), 0)

    def test_an_unresolvable_hostile_target_name_is_shown_as_plain_text(self):
        hostile = "[click](http://evil.example) <b>x</b>"
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror):
            at = self.new_scan_form(5000, ns_target=hostile)
            at.button(key="ns_check").click().run()
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any(hostile in t.value for t in at.text))
        for element in list(at.markdown) + list(at.error) + list(at.warning) + list(at.info) + list(at.success):
            self.assertNotIn("evil.example", element.value)

    def test_scanning_is_switched_off_when_the_interface_is_exposed(self):
        with mock.patch("ui_data.is_network_exposed", return_value=True):
            at = self.go_to(self.start(), "New Scan")
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("Scanning is switched off" in e.value for e in at.error))
        self.assertEqual(len(at.text_input), 0)
        self.assertEqual(self.buttons(at, "ns_check"), [])

    def test_a_scan_cannot_be_saved_into_an_old_database_and_it_is_left_untouched(self):
        make_v2_db(self.path)
        before = Path(self.path).read_bytes()
        server = FakeServer(greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
        try:
            at = self.scan_through_the_page(server.port, save=False)
        finally:
            server.stop()
        self.assertEqual(list(at.exception), [])
        self.assertTrue(any("cannot be saved" in w.value for w in at.warning))
        self.assertTrue(any("python storage.py" in t.value for t in at.text))
        self.assertEqual(self.buttons(at, "ns_save"), [])
        self.assertEqual(Path(self.path).read_bytes(), before)
        self.assertEqual(os.listdir(self.tmp.name), ["portwatch.db"])


if __name__ == "__main__":
    unittest.main()

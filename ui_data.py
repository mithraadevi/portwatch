"""PortWatch web interface: the data layer.

Everything the interface needs to know is worked out here, in plain Python with no
Streamlit import, so it can be tested like the rest of PortWatch. app.py only
displays what these functions return.

Browsing is READ-ONLY. open_readonly() opens the database in SQLite's read-only mode,
so no browsing page can change a scan, add one, or upgrade the database by accident.
(Upgrading is done once by running `python storage.py`.) The only writing the interface
does is save_scan_result(), which the New Scan page calls when you click Save.

Scan data comes from other machines (banners) and from the user (target names), so
it is UNTRUSTED text. The functions here return it unchanged and the interface shows
it only through widgets that never interpret it (tables, st.text, st.code, st.json),
never through Markdown or HTML.
"""

import math
import os
import sqlite3
from datetime import datetime
from pathlib import Path

import banner
import chain
import risk
import scanner
import storage

ENV_DB = "PORTWATCH_DB"  # lets you point the interface at another database file


LOCAL_ADDRESSES = ("localhost", "127.0.0.1", "::1")


def is_network_exposed(server_address):
    """True if Streamlit is not restricted to this computer.

    An unset address (None) means Streamlit's default, which listens on every network
    interface, so anyone who can reach the machine could read the scan history.
    """
    return server_address not in LOCAL_ADDRESSES


def db_path():
    """The database the interface reads: $PORTWATCH_DB, or portwatch.db in the current folder."""
    return os.environ.get(ENV_DB) or storage.DEFAULT_DB


def open_readonly(path):
    """Open the database read-only. Returns (connection, None) or (None, message).

    Never creates a file (a missing database is reported, not created) and never
    upgrades an old database (it asks you to run storage.py instead).
    """
    p = Path(path)
    if not p.is_file():
        return None, (f"No database found at {p.resolve()}. Run `python run_scan.py` and save a "
                      "scan first, or start the interface from the PortWatch folder.")
    try:
        conn = sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        has_scans = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scans'"
                                 ).fetchone() is not None
    except sqlite3.DatabaseError as err:
        return None, f"{p.name} could not be read as a PortWatch database ({err})."

    if not has_scans:
        conn.close()
        return None, f"{p.name} is not a PortWatch database (it has no scans table)."
    if version > storage.SCHEMA_VERSION:
        conn.close()
        return None, (f"{p.name} was made by a newer version of PortWatch (schema {version}). "
                      "Update PortWatch.")
    if version < storage.SCHEMA_VERSION:
        conn.close()
        return None, (f"{p.name} uses an older layout (schema {version}) and needs a one-time "
                      "upgrade. Run `python storage.py` once (it makes a backup first), then "
                      "reload this page.")
    return conn, None


def format_time(iso_text):
    """'2026-11-22T06:44:21.7+00:00' -> '2026-11-22 06:44 UTC'. Unreadable text is returned as is."""
    try:
        when = datetime.fromisoformat(iso_text)
    except (TypeError, ValueError):
        return str(iso_text)
    return when.strftime("%Y-%m-%d %H:%M UTC")


def history_status(verification, scan_id):
    """'verified', 'pre-chain' or 'broken' for one scan."""
    return verification.get(scan_id, {"status": "pre-chain"})["status"]


def scan_rows(db, verification=None):
    """Rows for the History table, newest first."""
    verification = verification if verification is not None else chain.verify(db)["scans"]
    labels = {"verified": "verified", "pre-chain": "pre-chain", "broken": "BROKEN"}
    rows = []
    for s in storage.list_scans(db):
        rows.append({
            "ID": s["id"],
            "Target": s["target"],
            "Address": s["resolved_ip"],
            "Ports": s["ports"],
            "Started": format_time(s["started_at"]),
            "Authorization": "recorded" if s["audited"] else "pre-audit",
            "History": labels[history_status(verification, s["id"])],
        })
    return rows


def scan_label(s):
    """One-line description of a scan (an item of storage.list_scans) for a drop-down."""
    return (f"#{s['id']}  {s['target']}  {s['resolved_ip']}  ports {s['ports']}  "
            f"{format_time(s['started_at'])}")


def verification_message(result):
    """(level, text) for the banner above the History table. level: success / info / error."""
    if result["total"] == 0:
        return "info", "No saved scans yet."
    if not result["ok"]:
        first = result["first_break"]["scan_id"]
        return "error", (f"History verification FAILED: the first problem is at scan #{first}. "
                         "Scans may have been altered or removed. Run `python run_verify.py` for "
                         "details.")
    if result["verified"] == 0:
        return "info", (f"{result['pre_chain']} scan(s), all saved before fingerprints existed, so "
                        "none can be verified. The chain starts with the next scan you save.")
    text = f"History verification passed: {result['verified']} scan(s) verified, no changes detected."
    if result["pre_chain"]:
        text += f" {result['pre_chain']} older scan(s) are pre-chain and cannot be verified."
    return "success", text


def describe_scan(scan):
    """Header facts about one scan, as (label, value) pairs ready to display as text."""
    cfg = scan["config"]
    family = f"IPv{cfg['ip_version']}" if "ip_version" in cfg else "IPv4"
    ack = scan.get("acknowledgment")
    if ack:
        authorization = f"confirmed by {ack['operator']} at {format_time(ack['acknowledged_at'])}"
    else:
        authorization = "no record (pre-audit scan)"
    others = [a for a in cfg.get("resolved_addresses", []) if a != scan["resolved_ip"]]
    pairs = [
        ("Target", scan["target"]),
        ("Address scanned", f"{scan['resolved_ip']} ({family})"),
    ]
    if others:
        pairs.append(("Also resolves to (not scanned)", ", ".join(others)))
    pairs += [
        ("Ports", f"{cfg['start_port']}-{cfg['end_port']}"),
        ("Started", format_time(scan["started_at"])),
        ("Timeout", f"{cfg['timeout']} s"),
        ("Authorization", authorization),
        ("Scanner version", str(cfg.get("scanner_version", "unknown"))),
        ("Identification rules", str(cfg.get("rules_version", "unknown"))),
    ]
    return pairs


def state_counts(scan):
    return scanner.summarize(scan)


def finding_rows(assessment):
    """Rows for the findings table (one per open port)."""
    return [{
        "Port": f["port"],
        "Service": f["service"],
        "Severity": f["severity"],
        "Confidence": f["confidence"],
        "Evidence": f["evidence"],
        "Points": f["points"],
        "Why it matters": f["why"],
        "What to do": f["recommendation"],
        "Notes": " ".join(f["notes"]),
    } for f in assessment["findings"]]


def banner_rows(scan):
    """(port, banner text) for open ports that sent a banner. The text is untrusted."""
    return [(r["port"], r["banner"]) for r in scan["results"]
            if r["state"] == "OPEN" and r.get("banner")]


def unchecked_rows(scan):
    """Ports without a definite answer (NO_RESPONSE or ERROR), as table rows."""
    return [{"Port": r["port"], "State": r["state"], "Detail": r.get("detail", "")}
            for r in scan["results"] if r["state"] in ("NO_RESPONSE", "ERROR")]


def scan_view(scan):
    """Everything the Results page shows for one loaded scan."""
    assessment = risk.assess(scan)
    return {
        "facts": describe_scan(scan),
        "counts": state_counts(scan),
        "assessment": assessment,
        "findings": finding_rows(assessment),
        "banners": banner_rows(scan),
        "unchecked": unchecked_rows(scan),
    }


# ---------- Drift page ----------

def default_pair(scans):
    """(older_id, newer_id) to pre-select on the Drift page, or None if fewer than two scans.

    'scans' is storage.list_scans() output (newest first). The newer scan is the newest
    one; the older scan is the most recent earlier scan of the SAME address, because only
    those can be compared fairly. If none exists, it falls back to the second newest.
    """
    if len(scans) < 2:
        return None
    newest = scans[0]
    for earlier in scans[1:]:
        if earlier["resolved_ip"] == newest["resolved_ip"]:
            return earlier["id"], newest["id"]
    return scans[1]["id"], newest["id"]


_REASONS = {"target_changed": "changed on the target",
            "rules_differ": "identification rules differ"}


def drift_counts(result):
    """Numbers shown above the drift tables."""
    return {
        "Compared": result["compared_ports"],
        "Newly opened": len(result["newly_opened"]),
        "Newly closed": len(result["newly_closed"]),
        "Service changes": len(result["service_changed"]),
        "Severity changes": len(result["severity_changed"]),
        "Not compared": len(result["unknown_ports"]),
    }


def drift_headline(result):
    """(level, text) for the headline of a comparison. The text is always fixed wording."""
    if not result["comparable"]:
        return "warning", "These scans were not compared."
    if result["has_drift"]:
        return "warning", "Drift detected between these two scans."
    rules_only = any(c["reason"] == "rules_differ"
                     for c in result["service_changed"] + result["severity_changed"])
    if rules_only:
        return "info", ("No change in port states. The label changes below come from differing "
                        "identification rules, not from the target.")
    return "success", "No drift in the compared ports."


def _port_row(item):
    return {"Port": item["port"], "Service": item.get("service") or "",
            "Product": item.get("product") or ""}


def drift_tables(result):
    """Rows for each drift table. Product text comes from banners and is untrusted."""
    return {
        "Newly opened ports": [_port_row(i) for i in result["newly_opened"]],
        "Newly closed ports": [_port_row(i) for i in result["newly_closed"]],
        "Service changes": [{
            "Port": c["port"],
            "Before": c["old_service"] + (f" ({c['old_product']})" if c["old_product"] else ""),
            "After": c["new_service"] + (f" ({c['new_product']})" if c["new_product"] else ""),
            "Why": _REASONS[c["reason"]],
        } for c in result["service_changed"]],
        "Severity changes": [{
            "Port": c["port"], "Before": c["old"], "After": c["new"], "Why": _REASONS[c["reason"]],
        } for c in result["severity_changed"]],
        "Not compared (no definite answer in one scan)": [{
            "Port": u["port"],
            "Older scan": u["old_state"] or "not scanned",
            "Newer scan": u["new_state"] or "not scanned",
        } for u in result["unknown_ports"]],
    }


# ---------- New Scan page ----------

def check_request(target, start, end, timeout, ip_version):
    """Validate a scan request and resolve the target. Returns (resolved, None) or (None, message).

    Uses exactly the checks the command-line tool uses. The message can contain the
    target name, so it must be shown as plain text only.
    """
    try:
        scanner.validate_scan_request(start, end, timeout, scanner.DEFAULT_WORKERS)
        resolved = scanner.resolve_target(target, ip_version)
    except ValueError as err:
        return None, str(err)
    return resolved, None


def estimate_seconds(start, end, timeout, workers=None):
    """Worst-case duration in seconds if every port runs into the timeout."""
    workers = workers or scanner.DEFAULT_WORKERS
    ports = end - start + 1
    return int(math.ceil(math.ceil(ports / workers) * timeout))


def run_scan(target, start, end, timeout, ip_version, resolved, acknowledgment):
    """Scan the already-resolved (and already-acknowledged) address and identify services.

    Mirrors run_scan.py: the scan uses exactly the address the user confirmed, and the
    authorization record travels with the scan.
    """
    result = scanner.scan(target, start, end, timeout=timeout, ip_version=ip_version,
                          resolved=resolved)
    result["acknowledgment"] = acknowledgment
    banner.enrich(result, timeout=max(timeout, 2.0))
    return result


def can_save(path):
    """(True, None) if a scan can be saved to this database path, else (False, reason).

    A missing file is fine (saving creates it). An existing file must be a current
    PortWatch database; an old one is NOT upgraded here (run `python storage.py`).
    """
    if not Path(path).exists():
        return True, None
    conn, problem = open_readonly(path)
    if conn is None:
        return False, problem
    conn.close()
    return True, None


def save_scan_result(path, result):
    """Save a finished scan. Returns (scan_id, fingerprint). Raises ValueError if it cannot."""
    ok, problem = can_save(path)
    if not ok:
        raise ValueError(problem)
    try:
        db = storage.connect(path)
        try:
            scan_id = storage.save_scan(db, result)
            fingerprint = db.execute("SELECT record_hash FROM scans WHERE id = ?",
                                     (scan_id,)).fetchone()[0]
        finally:
            db.close()
    except sqlite3.Error as err:
        raise ValueError(f"The scan could not be saved ({err}).")
    return scan_id, fingerprint


def anchor_message(found_scan_id):
    """(level, text) for the fingerprint check. Never repeats what the user typed."""
    if found_scan_id is None:
        return "error", ("No scan in this database has that fingerprint. The scan was removed or "
                         "altered, or the fingerprint was copied incorrectly. Check the copy first.")
    return "success", (f"That fingerprint belongs to scan #{found_scan_id}, and the scan is still "
                       "in the history.")

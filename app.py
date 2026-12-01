"""PortWatch web interface: History, Results, Drift and New Scan.

Start it from the PortWatch folder:
    streamlit run app.py

History, Results and Drift only READ the saved scan database (it is opened read-only).
New Scan is the one page that acts: it scans only after you confirm authorization for
the exact address it resolved, and it saves only when you click Save.

SAFETY RULES for this file
  1. Text that comes from scans or from the user (target names, banners, notes, error
     messages that repeat a target) is untrusted. Show it only with st.dataframe,
     st.text, st.code and st.json, which never interpret it. Never pass it to
     st.markdown, st.write, st.error/warning/info/success or unsafe_allow_html, where
     it could render links, images or HTML. Those need fixed wording.
  2. Scanning is switched off whenever the interface is reachable from the network.
  3. A scan runs only after the confirmation box for the resolved address is ticked,
     and it scans exactly that address.
"""

import streamlit as st

import audit
import chain
import drift
import scanner
import storage
import ui_data

PAGES = ["History", "Results", "Drift", "New Scan"]


def show_history(db):
    st.header("History")
    verification = chain.verify(db)
    level, text = ui_data.verification_message(verification)
    getattr(st, level)(text)

    rows = ui_data.scan_rows(db, verification["scans"])
    if not rows:
        return
    st.dataframe(rows, hide_index=True)
    st.caption("Open the Results page to see the findings of any scan listed here.")

    if verification["latest_hash"]:
        with st.expander("Latest fingerprint (keep a copy outside this database)"):
            st.code(verification["latest_hash"], language=None)
            st.caption("This is the only way to notice if the newest scans are ever removed. "
                       "Keep it in a note, an e-mail to yourself, or a commit message.")
    with st.expander("Check a fingerprint you kept"):
        kept = st.text_input("Fingerprint", key="anchor_input")
        if kept.strip():
            level, text = ui_data.anchor_message(chain.find_anchor(db, kept))
            getattr(st, level)(text)

    with st.expander("What do these columns mean?"):
        st.text(
            "Authorization: 'recorded' means the operator confirmed permission before the scan.\n"
            "               'pre-audit' means the scan was saved before that record existed.\n"
            "History:       'verified' means the scan's fingerprint matches its data and links\n"
            "               to the scan before it.\n"
            "               'pre-chain' means it was saved before fingerprints existed.\n"
            "               'BROKEN' means the saved data no longer matches its fingerprint.")


def render_scan(scan, view):
    """The report for one scan (saved or not): verdict, counts, findings and details."""
    assessment = view["assessment"]
    st.subheader(assessment["verdict"])
    cols = st.columns(5)
    cols[0].metric("Exposure score", assessment["exposure_score"])
    cols[1].metric("Open", view["counts"]["OPEN"])
    cols[2].metric("Closed", view["counts"]["CLOSED"])
    cols[3].metric("No response", view["counts"]["NO_RESPONSE"])
    cols[4].metric("Errors", view["counts"]["ERROR"])

    st.subheader("Findings")
    if view["findings"]:
        st.dataframe(view["findings"], hide_index=True)
    else:
        st.text("No open ports found in this range.")
    if assessment["needs_review"]:
        st.warning("Open ports that could not be identified (not scored): "
                   + ", ".join(str(p) for p in assessment["needs_review"]))
    for note in assessment["coverage_notes"]:
        st.info(note)

    if view["unchecked"]:
        with st.expander(f"Ports without a definite answer ({len(view['unchecked'])})"):
            st.dataframe(view["unchecked"], hide_index=True)

    if view["banners"]:
        with st.expander("Service banners (text sent by the scanned system)"):
            st.caption("Shown exactly as received, after cleaning. Treat it as untrusted.")
            for port, text in view["banners"]:
                st.text(f"Port {port}")
                st.code(text, language=None)

    with st.expander("Scan details"):
        for label, value in view["facts"]:
            st.text(f"{label}: {value}")
        st.json(scan["config"])
        st.text("Fingerprint: " + (scan.get("fingerprint") or "none (pre-chain or not saved yet)"))

    st.caption(assessment["disclaimer"])


def show_results(db):
    st.header("Results")
    scans = storage.list_scans(db)
    if not scans:
        st.info("No saved scans yet. Run a scan on the New Scan page or with "
                "`python run_scan.py`, and save it.")
        return

    by_id = {s["id"]: s for s in scans}
    chosen = st.selectbox("Scan", options=list(by_id), format_func=lambda i: ui_data.scan_label(by_id[i]))
    scan = storage.load_scan(db, chosen)
    view = ui_data.scan_view(scan)

    # History status of this scan.
    verification = chain.verify(db)["scans"]
    status = ui_data.history_status(verification, chosen)
    if status == "broken":
        st.error("This scan FAILED history verification: " + "; ".join(verification[chosen]["problems"]))
    elif status == "pre-chain":
        st.info("This scan was saved before fingerprints existed, so it cannot be verified.")
    else:
        st.success("This scan passed history verification.")

    render_scan(scan, view)


def show_drift(db):
    st.header("Drift")
    scans = storage.list_scans(db)
    pair = ui_data.default_pair(scans)
    if pair is None:
        st.info("Drift compares two saved scans, so it needs at least two. Run a scan on the "
                "New Scan page or with `python run_scan.py`, and save it.")
        return

    ids = [s["id"] for s in scans]
    by_id = {s["id"]: s for s in scans}

    def label(i):
        return ui_data.scan_label(by_id[i])

    older = st.selectbox("Older scan", ids, index=ids.index(pair[0]), format_func=label, key="drift_old")
    newer = st.selectbox("Newer scan", ids, index=ids.index(pair[1]), format_func=label, key="drift_new")
    if older == newer:
        st.info("Choose two different scans.")
        return

    old, new = storage.load_scan(db, older), storage.load_scan(db, newer)
    history = chain.verify(db)["scans"]
    result = drift.compare_scans(old, new, verification=history)

    if result["blocked_kind"] == "address":
        st.warning("These scans are of different addresses, so they may not be the same system.")
        st.text(result["blocked_reason"])
        if st.checkbox("Compare anyway (the results may not describe the same system)"):
            result = drift.compare_scans(old, new, allow_different_address=True, verification=history)

    level, text = ui_data.drift_headline(result)
    if not result["comparable"]:
        getattr(st, level)(text)
        st.text(result["blocked_reason"])
        return
    getattr(st, level)(text)

    counts = ui_data.drift_counts(result)
    for col, (name, value) in zip(st.columns(len(counts)), counts.items()):
        col.metric(name, value)

    for title, rows in ui_data.drift_tables(result).items():
        if rows:
            st.subheader(title)
            st.dataframe(rows, hide_index=True)

    # Warnings and notes can contain target names, so they are shown as plain text.
    if result["warnings"] or result["notes"]:
        with st.expander("Warnings and notes", expanded=bool(result["warnings"])):
            for w in result["warnings"]:
                st.text("WARNING: " + w)
            for n in result["notes"]:
                st.text("Note: " + n)
    st.caption("A difference between two scans is evidence of change, not proof.")


def show_new_scan(path):
    st.header("New scan")
    if ui_data.is_network_exposed(st.get_option("server.address")):
        st.error("Scanning is switched off because this interface is reachable from other "
                 "computers on your network. Anyone who could reach it could start scans from "
                 "this computer. Restart it from the PortWatch folder with "
                 "`streamlit run app.py` (or add `--server.address localhost`).")
        return

    st.warning("Only scan systems you own or have explicit permission to test, such as this "
               "computer or a host provided for testing.")
    target = st.text_input("Target (hostname or IP address)", value="localhost", key="ns_target")
    cols = st.columns(4)
    start = cols[0].number_input("Start port", min_value=1, max_value=65535, value=1, step=1, key="ns_start")
    end = cols[1].number_input("End port", min_value=1, max_value=65535, value=1024, step=1, key="ns_end")
    timeout = cols[2].number_input("Timeout (seconds)", min_value=0.1, max_value=float(scanner.MAX_TIMEOUT),
                                   value=3.0, step=0.5, key="ns_timeout")
    ip_version = cols[3].selectbox("IP version", ["auto", "4", "6"], key="ns_ip")
    request = (target.strip(), int(start), int(end), float(timeout), ip_version)
    st.caption("Use a timeout of 3 or more for this computer on Windows: closed local ports are "
               "slow to refuse connections.")

    # Step 1: resolve the target and show exactly which address would be scanned.
    if st.button("Check target", key="ns_check"):
        st.session_state.pop("ns_pending", None)
        st.session_state.pop("ns_saved", None)
        resolved, problem = ui_data.check_request(*request)
        if resolved is None:
            st.session_state.pop("ns_checked", None)
            st.error("This request cannot be run.")
            st.text(problem)                      # may repeat the target: plain text only
        else:
            rounds = st.session_state.get("ns_round", 0) + 1
            st.session_state["ns_round"] = rounds
            st.session_state["ns_checked"] = {"request": request, "resolved": resolved, "round": rounds}

    checked = st.session_state.get("ns_checked")
    if checked and checked["request"] != request:
        st.info("The settings changed since the target was checked. Check the target again.")
        checked = None

    # Step 2: confirm authorization for that exact address, then scan it.
    if checked:
        resolved = checked["resolved"]
        st.text(f"{request[0]} resolves to {resolved['address']} (IPv{resolved['version']}).")
        others = [a for a in resolved["all"] if a != resolved["address"]]
        if others:
            st.text("The name also resolves to: " + ", ".join(others) + " (these will not be scanned).")
        st.text(f"Worst case about {ui_data.estimate_seconds(request[1], request[2], request[3])} "
                "seconds, if every port runs into the timeout.")
        # The label is fixed wording plus a normalized IP address, so it is safe as Markdown.
        agreed = st.checkbox(audit.ACK_TEXT.format(address=resolved["address"]),
                             key=f"ns_ack_{checked['round']}")
        if st.button("Run scan", key="ns_run", disabled=not agreed):
            record = audit.acknowledgment_record()
            with st.spinner("Scanning..."):
                try:
                    result = ui_data.run_scan(request[0], request[1], request[2], request[3],
                                              request[4], resolved, record)
                except ValueError as err:
                    result = None
                    st.error("The scan could not run.")
                    st.text(str(err))
            if result is not None:
                st.session_state["ns_pending"] = result
                st.session_state.pop("ns_saved", None)

    saved = st.session_state.get("ns_saved")
    if saved:
        st.success(f"Saved as scan #{saved[0]}.")
        st.text("Fingerprint (keep a copy outside the database):")
        st.code(saved[1], language=None)

    pending = st.session_state.get("ns_pending")
    if pending:
        st.success("The scan finished. It has not been saved yet.")
        render_scan(pending, ui_data.scan_view(pending))
        ok, problem = ui_data.can_save(path)
        if not ok:
            st.warning("This scan cannot be saved to the current database.")
            st.text(problem)
        elif st.button("Save this scan to history", key="ns_save"):
            try:
                scan_id, fingerprint = ui_data.save_scan_result(path, pending)
            except ValueError as err:
                st.error("The scan could not be saved.")
                st.text(str(err))
            else:
                st.session_state["ns_saved"] = (scan_id, fingerprint)
                st.session_state.pop("ns_pending", None)
                st.rerun()


def main():
    st.set_page_config(page_title="PortWatch", layout="wide")
    st.sidebar.title("PortWatch")
    page = st.sidebar.radio("Page", PAGES)

    if ui_data.is_network_exposed(st.get_option("server.address")):
        st.warning("This interface is reachable from other computers on your network, so anyone "
                   "who can reach it can read your scan history. Start it from the PortWatch "
                   "folder with `streamlit run app.py`, or add `--server.address localhost`.")

    path = ui_data.db_path()
    st.sidebar.text("Database: " + path)
    st.sidebar.caption("History, Results and Drift are read-only. New Scan saves a scan only "
                       "when you click Save.")

    if page == "New Scan":
        show_new_scan(path)
        return

    db, problem = ui_data.open_readonly(path)
    if db is None:
        st.error(problem)
        return
    try:
        if page == "History":
            show_history(db)
        elif page == "Results":
            show_results(db)
        else:
            show_drift(db)
    finally:
        db.close()


main()

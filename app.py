
import streamlit as st
import pandas as pd
import sqlite3
import json
import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from io import StringIO

# ============================================================
# DHOFAR UNIVERSITY CYBERSIEM
# Development MVP - Defensive SIEM Dashboard
# ============================================================

APP_NAME = "Dhofar University CyberSIEM"
DB_PATH = "dhofar_cybersiem.db"

st.set_page_config(
    page_title=APP_NAME,
    page_icon="🛡️",
    layout="wide"
)

# ============================================================
# DATABASE
# ============================================================

def db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    with db() as conn:

        conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT NOT NULL,
            ingested_at TEXT NOT NULL,
            source TEXT,
            host TEXT,
            username TEXT,
            src_ip TEXT,
            event_type TEXT,
            action TEXT,
            severity TEXT,
            message TEXT,
            raw_event TEXT,
            fingerprint TEXT UNIQUE
        )
        """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT,
            source_ip TEXT,
            username TEXT,
            event_count INTEGER DEFAULT 1,
            status TEXT DEFAULT 'Open',
            assigned_to TEXT,
            dedupe_key TEXT UNIQUE
        )
        """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT,
            severity TEXT,
            description TEXT,
            owner TEXT,
            status TEXT DEFAULT 'Open',
            resolution TEXT
        )
        """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_name TEXT NOT NULL,
            asset_type TEXT,
            ip_address TEXT,
            department TEXT,
            criticality TEXT,
            owner TEXT,
            status TEXT DEFAULT 'Active',
            created_at TEXT
        )
        """)

        conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT
        )
        """)

        conn.commit()


initialize_database()


# ============================================================
# GENERAL HELPERS
# ============================================================

def utc_now():
    return datetime.now(timezone.utc)


def now_text():
    return utc_now().isoformat(timespec="seconds")


def read_table(table):
    allowed = {"events", "alerts", "incidents", "assets", "audit_log"}
    if table not in allowed:
        raise ValueError("Invalid table name.")

    with db() as conn:
        return pd.read_sql_query(
            f"SELECT * FROM {table} ORDER BY id DESC",
            conn
        )


def execute(sql, params=()):
    with db() as conn:
        cursor = conn.execute(sql, params)
        conn.commit()
        return cursor.lastrowid


def audit(action, details=""):
    execute(
        "INSERT INTO audit_log(created_at, action, details) VALUES (?, ?, ?)",
        (now_text(), action, details)
    )


def safe_text(value):
    if value is None:
        return ""
    return str(value).strip()[:5000]


def normalize_time(value):
    if value is None or str(value).strip() == "":
        return now_text()

    try:
        parsed = pd.to_datetime(value, utc=True, errors="coerce")
        if pd.isna(parsed):
            return now_text()
        return parsed.isoformat()
    except Exception:
        return now_text()


def event_fingerprint(event):
    canonical = json.dumps(event, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ============================================================
# LOG NORMALIZATION
# Supports common CSV/JSON field names.
# ============================================================

FIELD_ALIASES = {
    "event_time": [
        "event_time", "timestamp", "time", "@timestamp", "date"
    ],
    "source": [
        "source", "device", "log_source", "product", "vendor"
    ],
    "host": [
        "host", "hostname", "computer", "server", "device_name"
    ],
    "username": [
        "username", "user", "account", "user_name", "account_name"
    ],
    "src_ip": [
        "src_ip", "source_ip", "src", "client_ip", "ip_address"
    ],
    "event_type": [
        "event_type", "event", "type", "category", "event_name"
    ],
    "action": [
        "action", "activity", "result", "outcome"
    ],
    "severity": [
        "severity", "level", "priority"
    ],
    "message": [
        "message", "description", "details", "msg"
    ]
}


def find_field(record, aliases):
    lower_record = {
        str(key).lower(): value
        for key, value in record.items()
    }

    for alias in aliases:
        if alias in lower_record:
            return lower_record[alias]

    return ""


def normalize_event(record):
    normalized = {}

    for field, aliases in FIELD_ALIASES.items():
        normalized[field] = safe_text(find_field(record, aliases))

    normalized["event_time"] = normalize_time(
        normalized["event_time"]
    )

    normalized["source"] = normalized["source"] or "Imported Log"
    normalized["host"] = normalized["host"] or "Unknown"
    normalized["username"] = normalized["username"] or "Unknown"
    normalized["src_ip"] = normalized["src_ip"] or "Unknown"
    normalized["event_type"] = normalized["event_type"] or "General"
    normalized["action"] = normalized["action"] or "Unknown"
    normalized["severity"] = (
        normalized["severity"].upper() or "INFO"
    )
    normalized["message"] = normalized["message"] or "No message"

    normalized["raw_event"] = json.dumps(
        record,
        default=str,
        ensure_ascii=False
    )

    normalized["fingerprint"] = event_fingerprint(record)

    return normalized


def insert_events(records):
    inserted = 0
    duplicates = 0

    with db() as conn:
        for record in records:
            item = normalize_event(record)

            cursor = conn.execute("""
                INSERT OR IGNORE INTO events (
                    event_time, ingested_at, source, host,
                    username, src_ip, event_type, action,
                    severity, message, raw_event, fingerprint
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                item["event_time"],
                now_text(),
                item["source"],
                item["host"],
                item["username"],
                item["src_ip"],
                item["event_type"],
                item["action"],
                item["severity"],
                item["message"],
                item["raw_event"],
                item["fingerprint"]
            ))

            if cursor.rowcount:
                inserted += 1
            else:
                duplicates += 1

        conn.commit()

    audit(
        "Log import",
        f"Inserted {inserted} events; ignored {duplicates} duplicates."
    )

    return inserted, duplicates


# ============================================================
# FILE IMPORT
# ============================================================

def parse_uploaded_file(uploaded_file):
    filename = uploaded_file.name.lower()
    content = uploaded_file.getvalue()

    if filename.endswith(".csv"):
        df = pd.read_csv(StringIO(content.decode("utf-8-sig")))
        return df.fillna("").to_dict(orient="records")

    if filename.endswith(".json"):
        data = json.loads(content.decode("utf-8-sig"))

        if isinstance(data, list):
            return data

        if isinstance(data, dict):
            if isinstance(data.get("events"), list):
                return data["events"]
            return [data]

    raise ValueError("Only CSV and JSON files are supported.")


# ============================================================
# ALERT ENGINE
# ============================================================

def create_alert(
    rule_id,
    title,
    severity,
    description,
    source_ip="Unknown",
    username="Unknown",
    event_count=1,
    dedupe_key=None
):
    if dedupe_key is None:
        dedupe_key = (
            f"{rule_id}:{source_ip}:{username}:"
            f"{datetime.now(timezone.utc).strftime('%Y%m%d%H')}"
        )

    with db() as conn:
        cursor = conn.execute("""
            INSERT OR IGNORE INTO alerts (
                created_at, rule_id, title, severity,
                description, source_ip, username,
                event_count, status, dedupe_key
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)
        """, (
            now_text(),
            rule_id,
            title,
            severity,
            description,
            source_ip,
            username,
            event_count,
            dedupe_key
        ))
        conn.commit()
        created = cursor.rowcount > 0

    if created:
        audit("Alert created", f"{rule_id}: {title}")

    return created


def get_recent_events(minutes=60):
    cutoff = (
        utc_now() - timedelta(minutes=minutes)
    ).isoformat()

    with db() as conn:
        return pd.read_sql_query(
            """
            SELECT * FROM events
            WHERE event_time >= ?
            ORDER BY event_time DESC
            """,
            conn,
            params=(cutoff,)
        )


def detect_brute_force(events, threshold=5, window_minutes=10):
    if events.empty:
        return 0

    failed = events[
        events["action"].str.lower().str.contains(
            "fail|denied|invalid|reject",
            na=False
        )
        | events["event_type"].str.lower().str.contains(
            "failed|login_failure|authentication_failure",
            na=False
        )
    ]

    if failed.empty:
        return 0

    created = 0

    grouped = failed.groupby(["src_ip", "username"])

    for (src_ip, username), group in grouped:
        if len(group) >= threshold:
            key = f"BRUTE_FORCE:{src_ip}:{username}"

            if create_alert(
                "BRUTE_FORCE",
                "Possible Brute-Force Login Attempt",
                "High",
                (
                    f"{len(group)} failed authentication events "
                    f"were observed for account {username} "
                    f"from {src_ip} in the recent analysis window."
                ),
                src_ip,
                username,
                len(group),
                key
            ):
                created += 1

    return created


def detect_malware(events):
    if events.empty:
        return 0

    patterns = [
        "malware detected",
        "virus detected",
        "ransomware",
        "trojan detected",
        "endpoint threat",
        "quarantined malware"
    ]

    created = 0

    for _, event in events.iterrows():
        content = (
            str(event["message"]) + " " +
            str(event["event_type"])
        ).lower()

        if any(pattern in content for pattern in patterns):
            key = f"MALWARE:{event['fingerprint']}"

            if create_alert(
                "MALWARE_INDICATOR",
                "Malware Detection Indicator",
                "Critical",
                str(event["message"]),
                event["src_ip"],
                event["username"],
                1,
                key
            ):
                created += 1

    return created


def detect_privilege_changes(events):
    if events.empty:
        return 0

    patterns = [
        "privilege escalation",
        "administrator added",
        "admin account created",
        "role changed to administrator",
        "sudo command",
        "privileged access granted"
    ]

    created = 0

    for _, event in events.iterrows():
        content = (
            str(event["message"]) + " " +
            str(event["event_type"])
        ).lower()

        if any(pattern in content for pattern in patterns):
            key = f"PRIVILEGE:{event['fingerprint']}"

            if create_alert(
                "PRIVILEGE_CHANGE",
                "Privileged Account Activity",
                "High",
                str(event["message"]),
                event["src_ip"],
                event["username"],
                1,
                key
            ):
                created += 1

    return created


def detect_firewall_denials(events, threshold=20):
    if events.empty:
        return 0

    denied = events[
        events["action"].str.lower().str.contains(
            "block|deny|drop|reject",
            na=False
        )
        | events["event_type"].str.lower().str.contains(
            "firewall_denied|connection_blocked",
            na=False
        )
    ]

    if denied.empty:
        return 0

    created = 0

    for src_ip, group in denied.groupby("src_ip"):
        if len(group) >= threshold:
            key = f"FIREWALL_DENIAL:{src_ip}"

            if create_alert(
                "FIREWALL_DENIAL_SPIKE",
                "High Number of Firewall Denials",
                "Medium",
                (
                    f"{len(group)} blocked or denied events "
                    f"were observed from {src_ip}."
                ),
                src_ip,
                "Unknown",
                len(group),
                key
            ):
                created += 1

    return created


def run_detection():
    events = get_recent_events(minutes=60)

    total = 0
    total += detect_brute_force(events)
    total += detect_malware(events)
    total += detect_privilege_changes(events)
    total += detect_firewall_denials(events)

    audit(
        "Detection engine executed",
        f"Analyzed {len(events)} recent events; created {total} alerts."
    )

    return len(events), total


# ============================================================
# DEMONSTRATION DATA
# ============================================================

def insert_demo_data():
    current = utc_now()

    demo = []

    for i in range(7):
        demo.append({
            "timestamp": (
                current - timedelta(minutes=i * 2)
            ).isoformat(),
            "source": "University VPN",
            "host": "vpn-gateway",
            "username": "demo_user",
            "source_ip": "203.0.113.25",
            "event_type": "authentication_failure",
            "action": "failed",
            "severity": "WARNING",
            "message": "VPN login failed"
        })

    demo.extend([
        {
            "timestamp": current.isoformat(),
            "source": "Endpoint Security",
            "host": "demo-workstation",
            "username": "demo_user",
            "source_ip": "203.0.113.40",
            "event_type": "malware_detection",
            "action": "detected",
            "severity": "CRITICAL",
            "message": "Malware detected and quarantined"
        },
        {
            "timestamp": current.isoformat(),
            "source": "Windows Server",
            "host": "demo-server",
            "username": "demo_admin",
            "source_ip": "203.0.113.50",
            "event_type": "privilege_change",
            "action": "success",
            "severity": "HIGH",
            "message": "Administrator added to privileged group"
        },
    ])

    return insert_events(demo)


# ============================================================
# DASHBOARD
# ============================================================

def dashboard():
    st.title("🛡️ Dhofar University CyberSIEM")
    st.caption("Security Information and Event Management")

    events = read_table("events")
    alerts = read_table("alerts")
    incidents = read_table("incidents")
    assets = read_table("assets")

    open_alerts = (
        len(alerts[alerts["status"] == "Open"])
        if not alerts.empty else 0
    )

    critical_alerts = (
        len(alerts[alerts["severity"] == "Critical"])
        if not alerts.empty else 0
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Security Events", len(events))
    c2.metric("Open Alerts", open_alerts)
    c3.metric("Critical Alerts", critical_alerts)
    c4.metric("Registered Assets", len(assets))

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Events by severity")

        if not events.empty:
            chart = events["severity"].value_counts().reset_index()
            chart.columns = ["Severity", "Count"]
            st.bar_chart(chart.set_index("Severity"))
        else:
            st.info("No security events available.")

    with right:
        st.subheader("Alerts by severity")

        if not alerts.empty:
            chart = alerts["severity"].value_counts().reset_index()
            chart.columns = ["Severity", "Count"]
            st.bar_chart(chart.set_index("Severity"))
        else:
            st.info("No alerts available.")

    st.subheader("Recent security alerts")

    if alerts.empty:
        st.success("No alerts have been generated.")
    else:
        st.dataframe(
            alerts.head(10),
            use_container_width=True,
            hide_index=True
        )

    st.subheader("Recent events")

    if events.empty:
        st.info("Upload logs to start monitoring.")
    else:
        st.dataframe(
            events.head(10),
            use_container_width=True,
            hide_index=True
        )


# ============================================================
# LOG MANAGEMENT
# ============================================================

def log_management():
    st.header("Log Collection and Management")

    st.write(
        "Import security logs in CSV or JSON format. "
        "The application converts common field names into a normalized format."
    )

    uploaded = st.file_uploader(
        "Upload log file",
        type=["csv", "json"]
    )

    if uploaded is not None:
        try:
            records = parse_uploaded_file(uploaded)
            st.write(f"Records found: {len(records)}")

            if records:
                st.dataframe(
                    pd.DataFrame(records).head(10),
                    use_container_width=True
                )

            if st.button("Import logs", type="primary"):
                inserted, duplicates = insert_events(records)
                st.success(
                    f"Imported {inserted} new events. "
                    f"Ignored {duplicates} duplicates."
                )

        except Exception as exc:
            st.error(f"Could not read the file: {exc}")

    st.divider()

    if st.button("Load demonstration security logs"):
        inserted, duplicates = insert_demo_data()
        st.success(
            f"Demo data inserted: {inserted}. Duplicates ignored: {duplicates}."
        )

    if st.button("Run detection on imported logs"):
        count, alerts_created = run_detection()
        st.success(
            f"Analyzed {count} events. Created {alerts_created} new alerts."
        )


# ============================================================
# EVENT EXPLORER
# ============================================================

def event_explorer():
    st.header("Security Event Explorer")

    events = read_table("events")

    if events.empty:
        st.info("No events available.")
        return

    severities = sorted(events["severity"].dropna().unique().tolist())
    sources = sorted(events["source"].dropna().unique().tolist())

    selected_severity = st.multiselect(
        "Filter by severity",
        severities,
        default=severities
    )

    selected_source = st.multiselect(
        "Filter by source",
        sources,
        default=sources
    )

    filtered = events[
        events["severity"].isin(selected_severity)
        & events["source"].isin(selected_source)
    ]

    search = st.text_input("Search messages, users, IPs or hosts")

    if search:
        mask = filtered.astype(str).apply(
            lambda col: col.str.contains(
                re.escape(search),
                case=False,
                na=False
            )
        ).any(axis=1)

        filtered = filtered[mask]

    st.write(f"Matching events: {len(filtered)}")

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Export filtered events",
        filtered.to_csv(index=False).encode("utf-8"),
        file_name="dhofar_security_events.csv",
        mime="text/csv"
    )


# ============================================================
# ALERT MANAGEMENT
# ============================================================

def alert_management():
    st.header("Security Alert Management")

    alerts = read_table("alerts")

    if alerts.empty:
        st.info("No alerts generated.")
        return

    st.dataframe(
        alerts,
        use_container_width=True,
        hide_index=True
    )

    alert_id = st.selectbox(
        "Select alert ID",
        alerts["id"].tolist()
    )

    selected = alerts[alerts["id"] == alert_id].iloc[0]

    with st.form("update_alert"):
        status = st.selectbox(
            "Alert status",
            ["Open", "Investigating", "Resolved", "Closed"],
            index=(
                ["Open", "Investigating", "Resolved", "Closed"].index(
                    selected["status"]
                )
                if selected["status"] in
                ["Open", "Investigating", "Resolved", "Closed"]
                else 0
            )
        )

        assigned = st.text_input(
            "Assigned analyst",
            value=selected["assigned_to"] or ""
        )

        save = st.form_submit_button("Update alert")

    if save:
        execute(
            """
            UPDATE alerts
            SET status = ?, assigned_to = ?
            WHERE id = ?
            """,
            (status, assigned, int(alert_id))
        )

        audit("Alert updated", f"Alert {alert_id}: {status}")
        st.success("Alert updated.")
        st.rerun()


# ============================================================
# INCIDENT MANAGEMENT
# ============================================================

def incident_management():
    st.header("Security Incident Management")

    with st.form("new_incident"):
        title = st.text_input("Incident title")
        category = st.selectbox(
            "Category",
            [
                "Unauthorized Access",
                "Malware",
                "Phishing",
                "Data Exposure",
                "Network Security",
                "Account Compromise",
                "Other"
            ]
        )
        severity = st.selectbox(
            "Severity",
            ["Low", "Medium", "High", "Critical"]
        )
        description = st.text_area("Incident details")
        owner = st.text_input("Assigned team or analyst")

        submit = st.form_submit_button("Create incident")

    if submit:
        if not title.strip() or not description.strip():
            st.error("Enter an incident title and description.")
        else:
            execute(
                """
                INSERT INTO incidents (
                    created_at, title, category, severity,
                    description, owner, status
                )
                VALUES (?, ?, ?, ?, ?, ?, 'Open')
                """,
                (
                    now_text(),
                    title.strip(),
                    category,
                    severity,
                    description.strip(),
                    owner.strip()
                )
            )

            audit("Incident created", title)
            st.success("Incident created.")

    data = read_table("incidents")

    if not data.empty:
        st.subheader("Incident records")

        st.dataframe(
            data,
            use_container_width=True,
            hide_index=True
        )

        incident_id = st.selectbox(
            "Select incident",
            data["id"].tolist()
        )

        selected = data[data["id"] == incident_id].iloc[0]

        with st.form("edit_incident"):
            status = st.selectbox(
                "Status",
                ["Open", "Investigating", "Resolved", "Closed"]
            )

            resolution = st.text_area(
                "Investigation and resolution notes",
                value=selected["resolution"] or ""
            )

            update = st.form_submit_button("Save incident")

        if update:
            execute(
                """
                UPDATE incidents
                SET status = ?, resolution = ?
                WHERE id = ?
                """,
                (status, resolution, int(incident_id))
            )

            audit("Incident updated", f"Incident {incident_id}")
            st.success("Incident updated.")
            st.rerun()


# ============================================================
# ASSET MANAGEMENT
# ============================================================

def asset_management():
    st.header("University IT Asset Inventory")

    with st.form("new_asset"):
        name = st.text_input("Asset name")
        asset_type = st.selectbox(
            "Asset type",
            [
                "Server",
                "Firewall",
                "Router",
                "Switch",
                "Wireless Controller",
                "Database",
                "Application",
                "Endpoint",
                "Other"
            ]
        )

        ip = st.text_input("IP address or hostname")
        department = st.text_input("Department")
        criticality = st.selectbox(
            "Criticality",
            ["Low", "Medium", "High", "Critical"]
        )
        owner = st.text_input("Asset owner")

        submit = st.form_submit_button("Register asset")

    if submit:
        if not name.strip():
            st.error("Asset name is required.")
        else:
            execute(
                """
                INSERT INTO assets (
                    asset_name, asset_type, ip_address,
                    department, criticality, owner,
                    status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'Active', ?)
                """,
                (
                    name.strip(),
                    asset_type,
                    ip.strip(),
                    department.strip(),
                    criticality,
                    owner.strip(),
                    now_text()
                )
            )

            audit("Asset registered", name)
            st.success("Asset registered.")

    data = read_table("assets")

    st.subheader("Registered university assets")

    if data.empty:
        st.info("No assets registered.")
    else:
        st.dataframe(
            data,
            use_container_width=True,
            hide_index=True
        )


# ============================================================
# DETECTION RULES
# ============================================================

def detection_rules_page():
    st.header("Detection Rules")

    rules = [
        {
            "id": "BRUTE_FORCE",
            "name": "Brute-force login detection",
            "description": "Multiple failed login attempts from one IP/account.",
            "threshold": "5 or more failures in the analysis window."
        },
        {
            "id": "MALWARE_INDICATOR",
            "name": "Malware detection indicator",
            "description": "Recognizes malware-related text in imported security events.",
            "threshold": "A matching malware event."
        },
        {
            "id": "PRIVILEGE_CHANGE",
            "name": "Privileged account activity",
            "description": "Recognizes selected administrator or privilege-change messages.",
            "threshold": "A matching privilege-change event."
        },
        {
            "id": "FIREWALL_DENIAL_SPIKE",
            "name": "Firewall denial spike",
            "description": "Many blocked or denied events from one source IP.",
            "threshold": "20 or more events in the analysis window."
        }
    ]

    st.dataframe(
        pd.DataFrame(rules),
        use_container_width=True,
        hide_index=True
    )

    st.info(
        "These are starter rules. Before university deployment, "
        "validate them against actual log formats and establish approved "
        "thresholds with the university security team."
    )

    if st.button("Execute all detection rules", type="primary"):
        count, created = run_detection()
        st.success(
            f"Analyzed {count} recent events and created {created} alerts."
        )


# ============================================================
# REPORTS
# ============================================================

def reports_page():
    st.header("SIEM Reports")

    for table, filename in [
        ("events", "dhofar_events.csv"),
        ("alerts", "dhofar_alerts.csv"),
        ("incidents", "dhofar_incidents.csv"),
        ("assets", "dhofar_assets.csv")
    ]:
        data = read_table(table)

        st.subheader(table.title())

        if data.empty:
            st.info(f"No {table} data available.")
        else:
            st.download_button(
                f"Download {table} CSV",
                data.to_csv(index=False).encode("utf-8"),
                file_name=filename,
                mime="text/csv",
                key=f"download_{table}"
            )


# ============================================================
# AUDIT LOG
# ============================================================

def audit_page():
    st.header("Application Audit Log")

    data = read_table("audit_log")

    if data.empty:
        st.info("No application audit records.")
    else:
        st.dataframe(
            data,
            use_container_width=True,
            hide_index=True
        )


# ============================================================
# SIDEBAR AND NAVIGATION
# ============================================================

def main():
    st.sidebar.title("🛡️ Dhofar CyberSIEM")
    st.sidebar.caption("University Security Operations")

    page = st.sidebar.radio(
        "Navigation",
        [
            "Dashboard",
            "Log Management",
            "Event Explorer",
            "Detection Rules",
            "Alert Management",
            "Incident Management",
            "Asset Management",
            "Reports",
            "Audit Log",
            "About"
        ]
    )

    if page == "Dashboard":
        dashboard()

    elif page == "Log Management":
        log_management()

    elif page == "Event Explorer":
        event_explorer()

    elif page == "Detection Rules":
        detection_rules_page()

    elif page == "Alert Management":
        alert_management()

    elif page == "Incident Management":
        incident_management()

    elif page == "Asset Management":
        asset_management()

    elif page == "Reports":
        reports_page()

    elif page == "Audit Log":
        audit_page()

    elif page == "About":
        st.header("About Dhofar University CyberSIEM")

        st.write("""
        Dhofar University CyberSIEM is a defensive cybersecurity
        monitoring prototype designed to centralize security logs,
        detect suspicious events, manage alerts, and support
        incident investigation.

        This version supports CSV and JSON log imports. It is not
        yet connected to live university infrastructure.
        """)

        st.warning(
            "This development version has no user authentication or "
            "role-based access control. Do not expose it publicly or "
            "upload confidential university logs until security controls "
            "and institutional approval are in place."
        )

        st.markdown("### Technology")
        st.write(
            "Python, Streamlit, SQLite, Pandas and rule-based detection."
        )


if __name__ == "__main__":
    main()

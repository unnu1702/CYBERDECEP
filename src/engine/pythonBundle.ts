export interface PythonArtifactFile {
  path: string;
  title: string;
  description: string;
  content: string;
}

export const PYTHON_LAB_ARTIFACTS: PythonArtifactFile[] = [
  {
    path: 'docker-compose.yml',
    title: 'Isolated Docker Compose Sandbox (Fixed Egress & Volume Paths)',
    description:
      'Runs Cowrie, OpenCanary, and Vulnerable Web API strictly on 127.0.0.1 inside an internal Docker bridge with pinned LOG_DIR and healthchecks.',
    content: `services:
  cowrie_ssh:
    image: cowrie/cowrie:2.6.0
    container_name: decoy_cowrie_ssh
    ports:
      - "127.0.0.1:2222:2222"
    volumes:
      - ./logs/cowrie:/cowrie/cowrie-git/var/log/cowrie
    networks:
      - deception_isolated
    restart: unless-stopped
    mem_limit: 512m
    cpus: "0.50"

  vuln_web_api:
    build: ./decoys/vuln_api
    container_name: decoy_vuln_api
    environment:
      - LOG_DIR=/app/logs
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./logs/vuln_api:/app/logs
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]
      interval: 15s
      timeout: 3s
      retries: 3
    networks:
      - deception_isolated
    restart: unless-stopped
    mem_limit: 256m
    cpus: "0.25"

networks:
  deception_isolated:
    driver: bridge
    internal: true`,
  },
  {
    path: 'requirements.txt',
    title: 'Pinned Python Dependencies',
    description: 'Reproducible package pins recommended in Section 11.4.',
    content: `pyyaml==6.0.2
pandas==2.2.3
numpy==2.1.3
scikit-learn==1.6.1
lightgbm==4.5.0
streamlit==1.41.1
flask==3.1.0
requests==2.32.3
pytest==8.3.4`,
  },
  {
    path: 'src/event_collector.py',
    title: 'Fixed Event Collector (HMAC Pseudonym + Quarantine + Strict UTC)',
    description:
      'Addresses §11.4 issues: uses runtime/env HMAC secret instead of fixed public salt, validates ISO UTC timestamps, and quarantines malformed lines.',
    content: `import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Tuple

PSEUDONYM_SECRET = os.environ.get("LAB_PSEUDONYM_SECRET") or secrets.token_hex(32)

def pseudonymize_ip(ip_address: str) -> str:
    mac = hmac.new(PSEUDONYM_SECRET.encode("utf-8"), ip_address.strip().encode("utf-8"), hashlib.sha256)
    return f"src_{mac.hexdigest()[:10]}"

def parse_utc_iso(ts_value: str) -> str:
    if not isinstance(ts_value, str) or not ts_value.strip():
        raise ValueError("Missing timestamp")
    normalized = ts_value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError("Timestamp missing timezone offset")
    return dt.astimezone(timezone.utc).isoformat()

def collect_events_from_jsonl(file_path: str, source_type: str = "vuln_api") -> Tuple[List[Dict], List[Dict]]:
    if not os.path.exists(file_path):
        return [], []
    events, quarantined = [], []
    with open(file_path, "r", encoding="utf-8") as handle:
        for line in handle:
            raw_line = line.strip()
            if not raw_line:
                continue
            try:
                raw = json.loads(raw_line)
                event_time = parse_utc_iso(raw.get("timestamp", ""))
                events.append({
                    "schema_version": "1.0",
                    "event_id": raw.get("event_id") or str(uuid.uuid4()),
                    "event_time": event_time,
                    "ingestion_time": datetime.now(timezone.utc).isoformat(),
                    "source_pseudonym": pseudonymize_ip(raw.get("source_ip", raw.get("src_ip", "127.0.0.1"))),
                    "target_service": raw.get("target_service", "ssh" if source_type == "cowrie" else "http_api"),
                    "event_type": raw.get("event_type", raw.get("eventid", "http_request")),
                    "decoy_id": raw.get("decoy_id", "cowrie_ssh" if source_type == "cowrie" else "vuln_web_api"),
                    "features": {
                        "path": raw.get("path", "/"),
                        "auth_outcome": raw.get("auth_outcome", "none"),
                        "exploit_indicator": bool(raw.get("exploit_indicator", False)),
                        "command_family": raw.get("command_family", "none"),
                    },
                })
            except Exception as exc:
                quarantined.append({"reason": str(exc), "raw_line": raw_line[:240]})
    return events, quarantined`,
  },
  {
    path: 'src/session_manager.py',
    title: 'Inactivity-Timeout Session Manager (SQLite)',
    description:
      'Implements true elapsed-inactivity session boundaries (§8.2) instead of fixed clock-minute buckets.',
    content: `import json
import os
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List

class SessionManager:
    def __init__(self, db_path: str = "data/sessions.db", inactivity_minutes: int = 5):
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.db_path = db_path
        self.timeout = timedelta(minutes=inactivity_minutes)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    event_time TEXT NOT NULL,
                    source_pseudonym TEXT NOT NULL,
                    target_service TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    decoy_id TEXT NOT NULL,
                    ingestion_time TEXT NOT NULL,
                    features_json TEXT NOT NULL
                )
            """)
            conn.commit()

    def _resolve_inactivity_session(self, conn: sqlite3.Connection, source: str, event_time_iso: str) -> str:
        ev_dt = datetime.fromisoformat(event_time_iso)
        row = conn.execute(
            "SELECT session_id, event_time FROM events WHERE source_pseudonym = ? ORDER BY event_time DESC LIMIT 1",
            (source,),
        ).fetchone()
        if row:
            last_dt = datetime.fromisoformat(row["event_time"])
            if abs(ev_dt - last_dt) <= self.timeout:
                return row["session_id"]
        return f"sess_{source}_{ev_dt.strftime('%Y%m%dT%H%M%S')}"`,
  },
  {
    path: 'src/audit_logger.py',
    title: 'Hash-Chained Tamper-Evident Audit Logger',
    description:
      'Adds SHA-256 hash chaining (prev_hash -> record_hash) to audit_decisions.jsonl per §11.4.',
    content: `import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from typing import Dict, List

GENESIS_HASH = "0" * 64

def _hash_record(payload: Dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def log_decision(session_id: str, decision: Dict, log_path: str = "logs/audit_decisions.jsonl") -> Dict:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    existing = read_audit_log(log_path)
    prev_hash = existing[-1]["record_hash"] if existing else GENESIS_HASH
    base = {
        "decision_id": str(uuid.uuid4()),
        "logged_at": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "prev_hash": prev_hash,
        **decision,
    }
    base["record_hash"] = _hash_record(base)
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(base) + "\\n")
    return base

def read_audit_log(log_path: str = "logs/audit_decisions.jsonl") -> List[Dict]:
    if not os.path.exists(log_path):
        return []
    with open(log_path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]`,
  },
];

"""SHEN Unified Database Layer (SQLite + PostgreSQL with SQLAlchemy/Psycopg).

Provides seamless dual database support:
- Local Development: SQLite (default fallback, file or in-memory, zero config)
- Production (Vercel / Cloud): Managed PostgreSQL via standard DATABASE_URL / SHEN_DATABASE_URL / POSTGRES_URL.
- Unified cursor and connection abstraction providing standard DB-API interface with parameterized queries,
  automatic dialect translation (question-mark to named/positional, autoincrement/identity handling),
  serverless connection pooling, idempotent table creation, and model checkpoint storage.
"""
from __future__ import annotations
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

# Database configuration
DB_FILE = Path(os.getenv("SHEN_DB_PATH", Path(__file__).resolve().parent / "shen_security.db"))

def get_database_url() -> Optional[str]:
    """Retrieve and normalize database connection URL from environment variables."""
    for key in ("DATABASE_URL", "SHEN_DATABASE_URL", "POSTGRES_URL", "POSTGRES_PRISMA_URL"):
        url = os.getenv(key)
        if url and url.strip():
            u = url.strip()
            # Normalize scheme to SQLAlchemy's psycopg (v3) driver
            if u.startswith("postgres://"):
                u = "postgresql+psycopg://" + u[len("postgres://"):]
            elif u.startswith("postgresql://"):
                u = "postgresql+psycopg://" + u[len("postgresql://"):]
            # Ensure SSL for remote PostgreSQL hosts (e.g. Neon) unless already configured
            if (
                u.startswith("postgresql")
                and "sslmode=" not in u
                and "localhost" not in u
                and "127.0.0.1" not in u
            ):
                sep = "&" if "?" in u else "?"
                u = f"{u}{sep}sslmode=require"
            return u
    return None

DATABASE_URL = get_database_url()
IS_POSTGRES = DATABASE_URL is not None and ("postgres" in DATABASE_URL.lower())

_sqlalchemy_engine = None

def get_engine():
    global _sqlalchemy_engine
    if _sqlalchemy_engine is None and DATABASE_URL:
        try:
            from sqlalchemy import create_engine
            # Configure pooling suitable for serverless / Vercel
            engine_args: dict[str, Any] = {"pool_pre_ping": True}
            if IS_POSTGRES:
                engine_args.update({
                    "pool_size": int(os.getenv("DB_POOL_SIZE", "5")),
                    "max_overflow": int(os.getenv("DB_MAX_OVERFLOW", "10")),
                    "pool_recycle": 1800,
                })
            _sqlalchemy_engine = create_engine(DATABASE_URL, **engine_args)
        except Exception as e:
            print(f"[SHEN DB] Warning: Could not initialize SQLAlchemy engine with {DATABASE_URL}: {e}")
            _sqlalchemy_engine = None
    return _sqlalchemy_engine


class UnifiedCursor:
    """Cursor wrapper that normalizes SQLite and PostgreSQL (SQLAlchemy) query execution."""
    def __init__(self, raw_cursor=None, sa_conn=None, is_postgres: bool = False):
        self.raw_cursor = raw_cursor
        self.sa_conn = sa_conn
        self.is_postgres = is_postgres
        self.lastrowid: Optional[int] = None
        self._sa_result = None

    def _translate_sql(self, sql: str, params: Union[list, tuple, dict] = ()) -> tuple[str, Any]:
        """Translate SQL syntax and parameter markers between SQLite and PostgreSQL."""
        if not self.is_postgres:
            return sql, params

        # PostgreSQL adjustments
        cleaned_sql = sql
        # Replace SQLite specific functions
        cleaned_sql = re.sub(r"datetime\('now',\s*'utc'\)", "CURRENT_TIMESTAMP", cleaned_sql, flags=re.IGNORECASE)
        cleaned_sql = re.sub(r"datetime\('now'\)", "CURRENT_TIMESTAMP", cleaned_sql, flags=re.IGNORECASE)
        cleaned_sql = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "SERIAL PRIMARY KEY", cleaned_sql, flags=re.IGNORECASE)

        # Convert question marks to :p0, :p1 for SQLAlchemy named binding
        if "?" in cleaned_sql:
            param_dict = {}
            parts = cleaned_sql.split("?")
            new_parts = []
            for idx, part in enumerate(parts[:-1]):
                param_key = f"p{idx}"
                new_parts.append(f"{part}:{param_key}")
                param_dict[param_key] = params[idx] if idx < len(params) else None
            new_parts.append(parts[-1])
            return "".join(new_parts), param_dict

        return cleaned_sql, params

    def execute(self, sql: str, params: Union[list, tuple, dict] = ()) -> UnifiedCursor:
        if self.sa_conn is not None:
            from sqlalchemy import text
            trans_sql, trans_params = self._translate_sql(sql, params)
            # If INSERT into an auto-incrementing table and we need lastrowid
            if self.is_postgres and trans_sql.strip().upper().startswith("INSERT") and "RETURNING" not in trans_sql.upper():
                # Extract table name to see if returning primary key is helpful
                m = re.search(r"INSERT\s+INTO\s+([a-zA-Z0-9_]+)", trans_sql, re.IGNORECASE)
                if m:
                    tbl = m.group(1).lower()
                    pk_map = {
                        "events": "event_id",
                        "alerts": "alert_id",
                        "incidents": "incident_id",
                        "response_actions": "action_id",
                        "event_technique_mappings": "mapping_id",
                    }
                    if tbl in pk_map:
                        trans_sql = f"{trans_sql.rstrip(';')} RETURNING {pk_map[tbl]}"

            if isinstance(trans_params, (list, tuple)) and not isinstance(trans_params, dict):
                p_dict = {f"p{i}": v for i, v in enumerate(trans_params)} if trans_params else {}
                self._sa_result = self.sa_conn.execute(text(trans_sql), p_dict)
            else:
                self._sa_result = self.sa_conn.execute(text(trans_sql), trans_params or {})

            # Try capturing returning id
            try:
                if self._sa_result.returns_rows and trans_sql.strip().upper().startswith("INSERT"):
                    first_row = self._sa_result.first()
                    if first_row:
                        self.lastrowid = first_row[0]
            except Exception:
                pass
            return self
        else:
            self.raw_cursor.execute(sql, params)
            self.lastrowid = self.raw_cursor.lastrowid
            return self

    def executemany(self, sql: str, seq_of_params: list) -> UnifiedCursor:
        if self.sa_conn is not None:
            from sqlalchemy import text
            for p in seq_of_params:
                self.execute(sql, p)
            return self
        else:
            self.raw_cursor.executemany(sql, seq_of_params)
            return self

    def executescript(self, script: str) -> UnifiedCursor:
        if self.sa_conn is not None:
            from sqlalchemy import text
            # Split by semicolon and run each statement
            statements = [s.strip() for s in script.split(";") if s.strip()]
            for stmt in statements:
                trans_sql, _ = self._translate_sql(stmt, ())
                try:
                    self.sa_conn.execute(text(trans_sql))
                except Exception as e:
                    print(f"[SHEN DB] Schema statement warning: {e}")
                    try:
                        self.sa_conn.rollback()
                    except Exception:
                        pass
            return self
        else:
            self.raw_cursor.executescript(script)
            return self

    def fetchone(self) -> Any:
        if self.sa_conn is not None:
            if self._sa_result is None or not self._sa_result.returns_rows:
                return None

            row = self._sa_result.mappings().first()
            if row is None:
                return None

            return dict(row)
        else:
            return self.raw_cursor.fetchone()

    def fetchall(self) -> list[Any]:
        if self.sa_conn is not None:
            if self._sa_result is None or not self._sa_result.returns_rows:
                return []
            rows = self._sa_result.mappings().all()
            return [dict(r) for r in rows]
        else:
            return self.raw_cursor.fetchall()


class UnifiedConnection:
    """Connection context manager wrapping SQLite Connection or SQLAlchemy Connection."""
    def __init__(self, raw_conn=None, sa_conn=None, is_postgres: bool = False):
        self.raw_conn = raw_conn
        self.sa_conn = sa_conn
        self.is_postgres = is_postgres

    def cursor(self) -> UnifiedCursor:
        if self.sa_conn is not None:
            return UnifiedCursor(sa_conn=self.sa_conn, is_postgres=self.is_postgres)
        else:
            return UnifiedCursor(raw_cursor=self.raw_conn.cursor(), is_postgres=False)

    def commit(self) -> None:
        if self.sa_conn is not None:
            try:
                self.sa_conn.commit()
            except Exception:
                pass
        elif self.raw_conn is not None:
            self.raw_conn.commit()

    def rollback(self) -> None:
        if self.sa_conn is not None:
            try:
                self.sa_conn.rollback()
            except Exception:
                pass
        elif self.raw_conn is not None:
            self.raw_conn.rollback()

    def close(self) -> None:
        if self.sa_conn is not None:
            try:
                self.sa_conn.close()
            except Exception:
                pass
        elif self.raw_conn is not None:
            try:
                self.raw_conn.close()
            except Exception:
                pass

    def __enter__(self) -> UnifiedConnection:
        if self.raw_conn is not None:
            self.raw_conn.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()
        self.close()


def get_connection() -> UnifiedConnection:
    """Obtain a unified database connection (PostgreSQL if DATABASE_URL configured, SQLite otherwise)."""
    engine = get_engine()
    if engine is not None:
        try:
            conn = engine.connect()
            return UnifiedConnection(sa_conn=conn, is_postgres=IS_POSTGRES)
        except Exception as e:
            print(f"[SHEN DB] Error connecting to PostgreSQL: {e}. Falling back to SQLite.")

    # SQLite Fallback
    try:
        DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    conn = sqlite3.connect(str(DB_FILE), timeout=30.0)
    conn.row_factory = sqlite3.Row
    return UnifiedConnection(raw_conn=conn, is_postgres=False)


def init_db() -> None:
    """Initialize database tables, baseline tenants, MITRE catalogue, and run migrations."""
    with get_connection() as conn:
        cursor = conn.cursor()

        # Idempotent Schema Creation
        if conn.is_postgres:
            schema_sql = """
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                tenant_name TEXT NOT NULL,
                namespace TEXT NOT NULL UNIQUE,
                cloud_profile TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                requests_processed INTEGER DEFAULT 0,
                normal_events INTEGER DEFAULT 0,
                suspicious_events INTEGER DEFAULT 0,
                last_event_at TEXT,
                sensor_status TEXT DEFAULT 'monitoring',
                detection_status TEXT DEFAULT 'ready'
            );

            CREATE TABLE IF NOT EXISTS events (
                event_id SERIAL PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                timestamp TEXT NOT NULL,
                rule TEXT NOT NULL,
                priority TEXT NOT NULL,
                process_category TEXT,
                event_type TEXT,
                raw_json TEXT,
                is_suspicious INTEGER DEFAULT 0,
                confidence REAL DEFAULT 0.0,
                ground_truth INTEGER DEFAULT 0,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS alerts (
                alert_id SERIAL PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                event_type TEXT NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                ml_confidence REAL DEFAULT 0.0,
                context_risk REAL DEFAULT 0.0,
                status TEXT NOT NULL DEFAULT 'open',
                details TEXT,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS incidents (
                incident_id SERIAL PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT,
                signature TEXT,
                severity TEXT NOT NULL DEFAULT 'medium',
                risk_score REAL DEFAULT 50.0,
                status TEXT NOT NULL DEFAULT 'investigating',
                tenant_ids TEXT NOT NULL,
                event_ids TEXT NOT NULL,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS federated_rounds (
                round_id BIGINT PRIMARY KEY,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                participating_clients INTEGER NOT NULL,
                global_loss REAL,
                global_accuracy REAL,
                global_f1 REAL,
                notes TEXT
            );

            CREATE TABLE IF NOT EXISTS response_actions (
                action_id SERIAL PRIMARY KEY,
                alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
                tenant_id TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                approved_by TEXT,
                approved_at TEXT,
                policy_yaml TEXT,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS simulation_sessions (
                session_id TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'idle',
                speed REAL DEFAULT 1.0,
                started_at TEXT,
                ended_at TEXT,
                total_events INTEGER DEFAULT 0,
                normal_events INTEGER DEFAULT 0,
                suspicious_events INTEGER DEFAULT 0,
                incidents_count INTEGER DEFAULT 0,
                final_report TEXT
            );

            CREATE TABLE IF NOT EXISTS dataset_metadata (
                dataset_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                source TEXT NOT NULL,
                records_count INTEGER DEFAULT 0,
                features_mapped INTEGER DEFAULT 8,
                label_distribution TEXT,
                status TEXT NOT NULL DEFAULT 'ready',
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS threat_techniques (
                technique_id TEXT PRIMARY KEY,
                technique_name TEXT NOT NULL,
                tactic TEXT NOT NULL,
                tactic_id TEXT NOT NULL,
                description TEXT,
                url TEXT,
                default_severity TEXT DEFAULT 'high',
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS event_technique_mappings (
                mapping_id SERIAL PRIMARY KEY,
                event_id INTEGER NOT NULL REFERENCES events(event_id),
                technique_id TEXT NOT NULL,
                technique_name TEXT NOT NULL,
                tactic TEXT NOT NULL,
                confidence REAL NOT NULL,
                rationale TEXT NOT NULL,
                evidence TEXT,
                tenant_id TEXT NOT NULL,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS attack_graph_nodes (
                node_id TEXT PRIMARY KEY,
                node_type TEXT NOT NULL,
                label TEXT NOT NULL,
                tenant_id TEXT,
                properties TEXT,
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS attack_graph_edges (
                edge_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relationship_type TEXT NOT NULL,
                confidence REAL DEFAULT 1.0,
                rationale TEXT,
                supporting_event_ids TEXT,
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS model_checkpoints (
                model_id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );
            """
        else:
            schema_sql = """
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                tenant_name TEXT NOT NULL,
                namespace TEXT NOT NULL UNIQUE,
                cloud_profile TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                requests_processed INTEGER DEFAULT 0,
                normal_events INTEGER DEFAULT 0,
                suspicious_events INTEGER DEFAULT 0,
                last_event_at TEXT,
                sensor_status TEXT DEFAULT 'monitoring',
                detection_status TEXT DEFAULT 'ready'
            );

            CREATE TABLE IF NOT EXISTS events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                timestamp TEXT NOT NULL,
                rule TEXT NOT NULL,
                priority TEXT NOT NULL,
                process_category TEXT,
                event_type TEXT,
                raw_json TEXT,
                is_suspicious INTEGER DEFAULT 0,
                confidence REAL DEFAULT 0.0,
                ground_truth INTEGER DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS alerts (
                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
                event_type TEXT NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                ml_confidence REAL DEFAULT 0.0,
                context_risk REAL DEFAULT 0.0,
                status TEXT NOT NULL DEFAULT 'open',
                details TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS incidents (
                incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                signature TEXT,
                severity TEXT NOT NULL DEFAULT 'medium',
                risk_score REAL DEFAULT 50.0,
                status TEXT NOT NULL DEFAULT 'investigating',
                tenant_ids TEXT NOT NULL,
                event_ids TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS federated_rounds (
                round_id INTEGER PRIMARY KEY,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc')),
                participating_clients INTEGER NOT NULL,
                global_loss REAL,
                global_accuracy REAL,
                global_f1 REAL,
                notes TEXT
            );

            CREATE TABLE IF NOT EXISTS response_actions (
                action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL REFERENCES alerts(alert_id),
                tenant_id TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                approved_by TEXT,
                approved_at TEXT,
                policy_yaml TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS simulation_sessions (
                session_id TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'idle',
                speed REAL DEFAULT 1.0,
                started_at TEXT,
                ended_at TEXT,
                total_events INTEGER DEFAULT 0,
                normal_events INTEGER DEFAULT 0,
                suspicious_events INTEGER DEFAULT 0,
                incidents_count INTEGER DEFAULT 0,
                final_report TEXT
            );

            CREATE TABLE IF NOT EXISTS dataset_metadata (
                dataset_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                source TEXT NOT NULL,
                records_count INTEGER DEFAULT 0,
                features_mapped INTEGER DEFAULT 8,
                label_distribution TEXT,
                status TEXT NOT NULL DEFAULT 'ready',
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS threat_techniques (
                technique_id TEXT PRIMARY KEY,
                technique_name TEXT NOT NULL,
                tactic TEXT NOT NULL,
                tactic_id TEXT NOT NULL,
                description TEXT,
                url TEXT,
                default_severity TEXT DEFAULT 'high',
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS event_technique_mappings (
                mapping_id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL REFERENCES events(event_id),
                technique_id TEXT NOT NULL,
                technique_name TEXT NOT NULL,
                tactic TEXT NOT NULL,
                confidence REAL NOT NULL,
                rationale TEXT NOT NULL,
                evidence TEXT,
                tenant_id TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS attack_graph_nodes (
                node_id TEXT PRIMARY KEY,
                node_type TEXT NOT NULL,
                label TEXT NOT NULL,
                tenant_id TEXT,
                properties TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS attack_graph_edges (
                edge_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relationship_type TEXT NOT NULL,
                confidence REAL DEFAULT 1.0,
                rationale TEXT,
                supporting_event_ids TEXT,
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );

            CREATE TABLE IF NOT EXISTS model_checkpoints (
                model_id TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (datetime('now', 'utc'))
            );
            """

        cursor.executescript(schema_sql)

        # Seed initial tenants if empty
        cursor.execute("SELECT COUNT(*) FROM tenants")
        row = cursor.fetchone()
        count = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)
        if count == 0:
            cursor.executemany(
                """
                INSERT INTO tenants (tenant_id, tenant_name, namespace, cloud_profile, status, requests_processed, normal_events, suspicious_events, sensor_status, detection_status)
                VALUES (?, ?, ?, ?, 'active', 0, 0, 0, 'active', 'ready')
                """,
                [
                    ("T001", "AWS Cloud Environment", "tenant-aws", "aws-simulated"),
                    ("T002", "Azure Cloud Environment", "tenant-azure", "azure-simulated"),
                    ("T003", "Google Cloud Platform", "tenant-gcp", "gcp-simulated"),
                ],
            )

        # Seed MITRE ATT&CK techniques catalogue
        cursor.execute("SELECT COUNT(*) FROM threat_techniques")
        row = cursor.fetchone()
        tech_count = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)
        if tech_count == 0:
            from intelligence.mitre_catalogue import MITRE_ATTACK_CATALOGUE
            tech_rows = [
                (
                    tech["technique_id"],
                    tech["technique_name"],
                    tech["tactic"],
                    tech["tactic_id"],
                    tech["description"],
                    tech["url"],
                    tech["default_severity"],
                )
                for tech in MITRE_ATTACK_CATALOGUE.values()
            ]
            cursor.executemany(
                """
                INSERT INTO threat_techniques (technique_id, technique_name, tactic, tactic_id, description, url, default_severity)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                tech_rows,
            )

        conn.commit()


# --- Persistent Model Checkpoint Storage ---
def save_model_checkpoint(model_id: str, data: dict[str, Any]) -> None:
    """Store model checkpoint data persistently in database."""
    now = datetime.now(timezone.utc).isoformat()
    raw_json = json.dumps(data)
    with get_connection() as conn:
        cursor = conn.cursor()
        if conn.is_postgres:
            cursor.execute(
                """
                INSERT INTO model_checkpoints (model_id, data, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT (model_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at
                """,
                (model_id, raw_json, now)
            )
        else:
            cursor.execute(
                """
                INSERT INTO model_checkpoints (model_id, data, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(model_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at
                """,
                (model_id, raw_json, now)
            )
        conn.commit()


def get_model_checkpoint(model_id: str) -> Optional[dict[str, Any]]:
    """Retrieve model checkpoint data from database if available."""
    try:
        with get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT data FROM model_checkpoints WHERE model_id = ?", (model_id,))
            row = cursor.fetchone()
            if row:
                raw_data = row["data"] if isinstance(row, dict) else row[0]
                return json.loads(raw_data)
    except Exception:
        pass
    return None


# --- Tenants ---
def get_all_tenants() -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM tenants ORDER BY tenant_id")
        return [dict(row) for row in cursor.fetchall()]


def update_tenant_telemetry(tenant_id: str, is_suspicious: bool = False,
                            requests_delta: int = 1,
                            sensor_status: Optional[str] = None,
                            detection_status: Optional[str] = None) -> None:
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()
        if is_suspicious:
            cursor.execute(
                """
                UPDATE tenants
                SET requests_processed = requests_processed + ?,
                    suspicious_events = suspicious_events + 1,
                    last_event_at = ?,
                    sensor_status = COALESCE(?, sensor_status),
                    detection_status = COALESCE(?, detection_status)
                WHERE tenant_id = ?
                """,
                (requests_delta, now, sensor_status, detection_status, tenant_id),
            )
        else:
            cursor.execute(
                """
                UPDATE tenants
                SET requests_processed = requests_processed + ?,
                    normal_events = normal_events + 1,
                    last_event_at = ?,
                    sensor_status = COALESCE(?, sensor_status),
                    detection_status = COALESCE(?, detection_status)
                WHERE tenant_id = ?
                """,
                (requests_delta, now, sensor_status, detection_status, tenant_id),
            )
        conn.commit()


# --- Events ---
def record_event(tenant_id: str, timestamp: str, rule: str, priority: str,
                 process_category: str = "", event_type: str = "",
                 raw_json: Optional[dict[str, Any]] = None,
                 is_suspicious: bool = False, confidence: float = 0.0,
                 ground_truth: int = 0) -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO events (tenant_id, timestamp, rule, priority, process_category, event_type, raw_json, is_suspicious, confidence, ground_truth)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (tenant_id, timestamp, rule, priority, process_category, event_type,
             json.dumps(raw_json) if raw_json else "{}", 1 if is_suspicious else 0, confidence, ground_truth),
        )
        event_id = cursor.lastrowid or 0
        conn.commit()
        return event_id


def get_events(limit: int = 50, tenant_id: Optional[str] = None,
               is_suspicious: Optional[bool] = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        query = "SELECT * FROM events"
        params: list[Any] = []
        conditions: list[str] = []

        if tenant_id:
            conditions.append("tenant_id = ?")
            params.append(tenant_id)
        if is_suspicious is not None:
            conditions.append("is_suspicious = ?")
            params.append(1 if is_suspicious else 0)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY event_id DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, tuple(params))
        rows = cursor.fetchall()
        result = []
        for r in rows:
            d = dict(r)
            if "raw_json" in d and isinstance(d["raw_json"], str):
                try:
                    d["raw_json"] = json.loads(d["raw_json"])
                except Exception:
                    pass
            result.append(d)
        return result


def _json_serialize(obj: Any) -> str:
    def _default(o):
        if hasattr(o, "isoformat"):
            return o.isoformat()
        if hasattr(o, "__dict__"):
            return o.__dict__
        return str(o)
    return json.dumps(obj, default=_default)


# --- Alerts ---
def create_alert(tenant_id: str, event_type: str, risk_score: float, severity: str,
                 ml_confidence: float = 0.0, context_risk: float = 0.0,
                 details: Optional[dict[str, Any]] = None) -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO alerts (tenant_id, event_type, risk_score, severity, ml_confidence, context_risk, status, details)
            VALUES (?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (tenant_id, event_type, risk_score, severity, ml_confidence, context_risk,
             _json_serialize(details) if details else None),
        )
        alert_id = cursor.lastrowid or 0
        conn.commit()
        return alert_id


def get_alerts(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        if tenant_id:
            cursor.execute(
                "SELECT * FROM alerts WHERE tenant_id = ? ORDER BY alert_id DESC LIMIT ?",
                (tenant_id, limit),
            )
        else:
            cursor.execute("SELECT * FROM alerts ORDER BY alert_id DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        result = []
        for r in rows:
            d = dict(r)
            if "details" in d and isinstance(d["details"], str):
                try:
                    d["details"] = json.loads(d["details"])
                except Exception:
                    pass
            result.append(d)
        return result


def get_alert_by_id(alert_id: int) -> Optional[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        row = cursor.fetchone()
        if not row:
            return None
        d = dict(row)
        if "details" in d and isinstance(d["details"], str):
            try:
                d["details"] = json.loads(d["details"])
            except Exception:
                pass
        return d


# --- Incidents ---
def record_incident(title: str, description: str, signature: str,
                    severity: str, risk_score: float,
                    tenant_ids: list[str], event_ids: list[int]) -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO incidents (title, description, signature, severity, risk_score, status, tenant_ids, event_ids)
            VALUES (?, ?, ?, ?, ?, 'investigating', ?, ?)
            """,
            (title, description, signature, severity, risk_score,
             json.dumps(tenant_ids), json.dumps(event_ids)),
        )
        incident_id = cursor.lastrowid or 0
        conn.commit()
        return incident_id


def record_or_update_incident(
    title: str,
    description: str,
    signature: str,
    severity: str,
    risk_score: float,
    tenant_ids: list[str],
    event_ids: list[int],
    window_seconds: int = 300,
) -> tuple[int, bool]:
    """Find recent active incident with matching signature within time window and update it."""
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            SELECT incident_id, tenant_ids, event_ids, created_at, updated_at
            FROM incidents
            WHERE signature = ? AND status != 'resolved'
            ORDER BY incident_id DESC
            LIMIT 5
            """,
            (signature,),
        )
        candidates = cursor.fetchall()
        matched_id: Optional[int] = None
        existing_tenants: list[str] = []
        existing_events: list[int] = []

        now_dt = datetime.now(timezone.utc)
        for cand in candidates:
            cand_dict = dict(cand)
            time_str = cand_dict.get("updated_at") or cand_dict.get("created_at")
            if time_str:
                try:
                    c_dt = datetime.fromisoformat(str(time_str).replace("Z", "+00:00"))
                    if c_dt.tzinfo is None:
                        c_dt = c_dt.replace(tzinfo=timezone.utc)
                    if (now_dt - c_dt).total_seconds() <= window_seconds:
                        matched_id = int(cand_dict["incident_id"])
                        try:
                            existing_tenants = json.loads(cand_dict["tenant_ids"])
                        except Exception:
                            existing_tenants = []
                        try:
                            existing_events = json.loads(cand_dict["event_ids"])
                        except Exception:
                            existing_events = []
                        break
                except Exception:
                    continue

        if matched_id is not None:
            merged_tenants = sorted(list(set(existing_tenants + tenant_ids)))
            merged_events = sorted(list(set(existing_events + event_ids)))
            cursor.execute(
                """
                UPDATE incidents
                SET title = ?,
                    description = ?,
                    severity = ?,
                    risk_score = ?,
                    tenant_ids = ?,
                    event_ids = ?,
                    updated_at = ?
                WHERE incident_id = ?
                """,
                (
                    title,
                    description,
                    severity,
                    risk_score,
                    json.dumps(merged_tenants),
                    json.dumps(merged_events),
                    now,
                    matched_id,
                ),
            )
            conn.commit()
            return matched_id, False
        else:
            cursor.execute(
                """
                INSERT INTO incidents (title, description, signature, severity, risk_score, status, tenant_ids, event_ids, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'investigating', ?, ?, ?, ?)
                """,
                (title, description, signature, severity, risk_score, json.dumps(tenant_ids), json.dumps(event_ids), now, now),
            )
            new_id = cursor.lastrowid or 0
            conn.commit()
            return new_id, True


def get_incidents(limit: int = 20) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents ORDER BY incident_id DESC LIMIT ?", (limit,))
        rows = cursor.fetchall()
        result = []
        for r in rows:
            d = dict(r)
            for k in ("tenant_ids", "event_ids"):
                if k in d and isinstance(d[k], str):
                    try:
                        d[k] = json.loads(d[k])
                    except Exception:
                        d[k] = []
            result.append(d)
        return result


def get_incident_by_id(incident_id: int) -> Optional[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        row = cursor.fetchone()
        if not row:
            return None
        d = dict(row)
        for k in ("tenant_ids", "event_ids"):
            if k in d and isinstance(d[k], str):
                try:
                    d[k] = json.loads(d[k])
                except Exception:
                    d[k] = []
        return d


# --- Response Actions ---
def record_response_action(alert_id: int, tenant_id: str, action: str,
                           status: str = "pending", policy_yaml: Optional[str] = "") -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO response_actions (alert_id, tenant_id, action, status, policy_yaml)
            VALUES (?, ?, ?, ?, ?)
            """,
            (alert_id, tenant_id, action, status, policy_yaml or ""),
        )
        action_id = cursor.lastrowid or 0
        conn.commit()
        return action_id


def update_response_action(action_id: int, status: str, approved_by: Optional[str] = None) -> bool:
    with get_connection() as conn:
        cursor = conn.cursor()
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            """
            UPDATE response_actions
            SET status = ?, approved_by = ?, approved_at = ?
            WHERE action_id = ?
            """,
            (status, approved_by, now if approved_by else None, action_id),
        )
        conn.commit()
        return True


def get_response_actions(limit: int = 50) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM response_actions ORDER BY action_id DESC LIMIT ?", (limit,))
        return [dict(row) for row in cursor.fetchall()]


# --- Federated Rounds ---
def record_federated_round(round_id: int, participating_clients: int,
                           global_loss: float, global_accuracy: float,
                           global_f1: float, notes: str = "") -> None:
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.cursor()
        if conn.is_postgres:
            cursor.execute(
                """
                INSERT INTO federated_rounds (round_id, participating_clients, global_loss, global_accuracy, global_f1, notes, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (round_id) DO UPDATE SET
                    participating_clients = excluded.participating_clients,
                    global_loss = excluded.global_loss,
                    global_accuracy = excluded.global_accuracy,
                    global_f1 = excluded.global_f1,
                    notes = excluded.notes,
                    created_at = excluded.created_at
                """,
                (round_id, participating_clients, global_loss, global_accuracy, global_f1, notes, now),
            )
        else:
            cursor.execute(
                """
                INSERT OR REPLACE INTO federated_rounds (round_id, participating_clients, global_loss, global_accuracy, global_f1, notes, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (round_id, participating_clients, global_loss, global_accuracy, global_f1, notes, now),
            )
        conn.commit()


def get_federated_rounds() -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM federated_rounds ORDER BY round_id ASC")
        return [dict(row) for row in cursor.fetchall()]


# --- Simulation Sessions ---
def save_simulation_session(session_id: str, mode: str, status: str,
                            speed: float = 1.0, started_at: Optional[str] = None,
                            ended_at: Optional[str] = None,
                            total_events: int = 0, normal_events: int = 0,
                            suspicious_events: int = 0, incidents_count: int = 0,
                            final_report: Optional[dict[str, Any]] = None) -> None:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO simulation_sessions (session_id, mode, status, speed, started_at, ended_at, total_events, normal_events, suspicious_events, incidents_count, final_report)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (session_id, mode, status, speed, started_at, ended_at, total_events, normal_events, suspicious_events, incidents_count,
             json.dumps(final_report) if final_report else None),
        )
        conn.commit()


def get_latest_session() -> Optional[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM simulation_sessions ORDER BY started_at DESC LIMIT 1")
        row = cursor.fetchone()
        if not row:
            return None
        d = dict(row)
        if "final_report" in d and isinstance(d["final_report"], str):
            try:
                d["final_report"] = json.loads(d["final_report"])
            except Exception:
                pass
        return d


def reset_simulation_state() -> None:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE tenants SET requests_processed = 0, normal_events = 0, suspicious_events = 0, last_event_at = NULL")
        cursor.execute("DELETE FROM events")
        cursor.execute("DELETE FROM alerts")
        cursor.execute("DELETE FROM incidents")
        cursor.execute("DELETE FROM response_actions")
        cursor.execute("DELETE FROM event_technique_mappings")
        cursor.execute("DELETE FROM attack_graph_edges")
        cursor.execute("DELETE FROM attack_graph_nodes")
        cursor.execute("DELETE FROM simulation_sessions")
        conn.commit()


# --- System Statistics ---
def get_stats() -> dict[str, Any]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM events")
        row = cursor.fetchone()
        total_events = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM events WHERE is_suspicious = 1")
        row = cursor.fetchone()
        suspicious_events = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM alerts")
        row = cursor.fetchone()
        total_alerts = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'high' OR risk_score >= 70")
        row = cursor.fetchone()
        high_risk_alerts = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM incidents")
        row = cursor.fetchone()
        total_incidents = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM response_actions WHERE status = 'approved'")
        row = cursor.fetchone()
        quarantined_count = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM response_actions WHERE status = 'pending'")
        row = cursor.fetchone()
        pending_approvals = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT MAX(round_id) FROM federated_rounds")
        row = cursor.fetchone()
        latest_round = (row[0] if (row and not isinstance(row, dict)) else (row.get("max", 0) if isinstance(row, dict) else 0)) or 0

        cursor.execute("SELECT * FROM tenants ORDER BY tenant_id")
        tenant_stats = [dict(r) for r in cursor.fetchall()]

        cursor.execute("SELECT AVG(risk_score) FROM alerts")
        row = cursor.fetchone()
        avg_risk = (row[0] if (row and not isinstance(row, dict)) else (row.get("avg", 0.0) if isinstance(row, dict) else 0.0)) or 0.0

        current_risk_level = "low"
        if avg_risk >= 70:
            current_risk_level = "high"
        elif avg_risk >= 31:
            current_risk_level = "medium"

        return {
            "total_events": total_events,
            "suspicious_events": suspicious_events,
            "total_alerts": total_alerts,
            "high_risk_alerts": high_risk_alerts,
            "total_incidents": total_incidents,
            "quarantined_count": quarantined_count,
            "pending_approvals": pending_approvals,
            "latest_round": latest_round,
            "current_risk_level": current_risk_level,
            "avg_risk_score": round(float(avg_risk), 2),
            "tenants": tenant_stats,
        }


def get_analytics_data() -> dict[str, Any]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT tenant_id, tenant_name, requests_processed, normal_events, suspicious_events FROM tenants ORDER BY tenant_id")
        tenants = [dict(r) for r in cursor.fetchall()]

        cursor.execute("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")
        severity_dist = [dict(r) for r in cursor.fetchall()]

        cursor.execute("SELECT round_id, global_loss, global_accuracy, global_f1 FROM federated_rounds ORDER BY round_id ASC")
        fl_convergence = [dict(r) for r in cursor.fetchall()]

        cursor.execute("SELECT ground_truth, is_suspicious, COUNT(*) as count FROM events WHERE ground_truth IS NOT NULL GROUP BY ground_truth, is_suspicious")
        cm_rows = cursor.fetchall()
        cm = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
        for r in cm_rows:
            d = dict(r)
            gt = d["ground_truth"]
            pred = d["is_suspicious"]
            cnt = d["count"]
            if gt == 1 and pred == 1:
                cm["tp"] += cnt
            elif gt == 0 and pred == 1:
                cm["fp"] += cnt
            elif gt == 1 and pred == 0:
                cm["fn"] += cnt
            elif gt == 0 and pred == 0:
                cm["tn"] += cnt

        return {
            "tenants_activity": tenants,
            "severity_distribution": severity_dist,
            "federated_convergence": fl_convergence,
            "confusion_matrix": cm,
        }


# --- MITRE ATT&CK Mappings ---
def record_technique_mapping(
    event_id: int,
    technique_id: str,
    technique_name: str,
    tactic: str,
    confidence: float,
    rationale: str,
    evidence: str,
    tenant_id: str,
) -> int:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO event_technique_mappings (
                event_id, technique_id, technique_name, tactic,
                confidence, rationale, evidence, tenant_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event_id, technique_id, technique_name, tactic, confidence, rationale, evidence, tenant_id),
        )
        mapping_id = cursor.lastrowid or 0
        conn.commit()
        return mapping_id


def get_technique_mappings(limit: int = 50, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        if tenant_id:
            cursor.execute(
                """
                SELECT m.*, e.rule, e.timestamp, e.is_suspicious, e.confidence as model_confidence
                FROM event_technique_mappings m
                LEFT JOIN events e ON m.event_id = e.event_id
                WHERE m.tenant_id = ?
                ORDER BY m.mapping_id DESC
                LIMIT ?
                """,
                (tenant_id, limit),
            )
        else:
            cursor.execute(
                """
                SELECT m.*, e.rule, e.timestamp, e.is_suspicious, e.confidence as model_confidence
                FROM event_technique_mappings m
                LEFT JOIN events e ON m.event_id = e.event_id
                ORDER BY m.mapping_id DESC
                LIMIT ?
                """,
                (limit,),
            )
        return [dict(r) for r in cursor.fetchall()]


def get_threat_intel_overview() -> dict[str, Any]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM events")
        row = cursor.fetchone()
        total_events = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(DISTINCT signature) FROM incidents")
        row = cursor.fetchone()
        unique_incidents = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM incidents WHERE tenant_ids LIKE '%T001%' AND (tenant_ids LIKE '%T002%' OR tenant_ids LIKE '%T003%')")
        row = cursor.fetchone()
        cross_cloud_incidents = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM event_technique_mappings WHERE technique_id != 'T-UNMAPPED'")
        row = cursor.fetchone()
        mapped_events = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM event_technique_mappings WHERE technique_id = 'T-UNMAPPED'")
        row = cursor.fetchone()
        unmapped_events = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM incidents WHERE severity IN ('critical', 'high')")
        row = cursor.fetchone()
        crit_high_incidents = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute("SELECT COUNT(*) FROM incidents WHERE status = 'investigating'")
        row = cursor.fetchone()
        active_investigations = row[0] if (row and not isinstance(row, dict)) else (row.get("count", 0) if isinstance(row, dict) else 0)

        cursor.execute(
            """
            SELECT m.mapping_id, m.event_id, m.technique_id, m.technique_name,
                   m.tactic, m.confidence, m.rationale, m.evidence, m.tenant_id,
                   m.created_at, e.rule, e.priority, e.is_suspicious
            FROM event_technique_mappings m
            LEFT JOIN events e ON m.event_id = e.event_id
            ORDER BY m.mapping_id DESC
            LIMIT 10
            """
        )
        recent_records = [dict(r) for r in cursor.fetchall()]

        cursor.execute(
            """
            SELECT tactic, COUNT(*) as count
            FROM event_technique_mappings
            WHERE technique_id != 'T-UNMAPPED'
            GROUP BY tactic
            """
        )
        tactic_dist = {dict(r)["tactic"]: dict(r)["count"] for r in cursor.fetchall()}

        return {
            "total_events_analyzed": total_events,
            "unique_incidents": unique_incidents,
            "cross_cloud_incidents": cross_cloud_incidents,
            "mapped_events": mapped_events,
            "unmapped_events": unmapped_events,
            "critical_high_incidents": crit_high_incidents,
            "active_investigations": active_investigations,
            "recent_records": recent_records,
            "tactic_distribution": tactic_dist,
        }


def get_incident_investigation_detail(incident_id: int) -> Optional[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        inc_row = cursor.fetchone()
        if not inc_row:
            return None

        incident = dict(inc_row)
        for k in ("tenant_ids", "event_ids"):
            if k in incident and isinstance(incident[k], str):
                try:
                    incident[k] = json.loads(incident[k])
                except Exception:
                    incident[k] = []

        event_ids = incident.get("event_ids", [])
        events_detail = []
        technique_mappings = []

        if event_ids:
            # Fetch events
            ev_list = list(event_ids)[:50]
            if conn.is_postgres:
                placeholders = ", ".join([f":p{i}" for i in range(len(ev_list))])
                param_dict = {f"p{i}": v for i, v in enumerate(ev_list)}
                cursor.execute(f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY timestamp ASC", param_dict)
            else:
                placeholders = ", ".join(["?"] * len(ev_list))
                cursor.execute(f"SELECT * FROM events WHERE event_id IN ({placeholders}) ORDER BY timestamp ASC", tuple(ev_list))
            
            for er in cursor.fetchall():
                ed = dict(er)
                if "raw_json" in ed and isinstance(ed["raw_json"], str):
                    try:
                        ed["raw_json"] = json.loads(ed["raw_json"])
                    except Exception:
                        pass
                events_detail.append(ed)

            # Fetch mappings
            if conn.is_postgres:
                cursor.execute(f"SELECT * FROM event_technique_mappings WHERE event_id IN ({placeholders})", param_dict)
            else:
                cursor.execute(f"SELECT * FROM event_technique_mappings WHERE event_id IN ({placeholders})", tuple(ev_list))
            technique_mappings = [dict(m) for m in cursor.fetchall()]

        return {
            "incident": incident,
            "events": events_detail,
            "technique_mappings": technique_mappings,
        }


# --- Attack Graph Persistence ---
def save_graph_node(node_id: str, node_type: str, label: str, tenant_id: Optional[str], properties: dict[str, Any]) -> None:
    now = datetime.now(timezone.utc).isoformat()
    raw_props = json.dumps(properties, default=str)
    with get_connection() as conn:
        cursor = conn.cursor()
        if conn.is_postgres:
            cursor.execute(
                """
                INSERT INTO attack_graph_nodes (node_id, node_type, label, tenant_id, properties, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (node_id) DO UPDATE SET
                    node_type = excluded.node_type,
                    label = excluded.label,
                    tenant_id = excluded.tenant_id,
                    properties = excluded.properties,
                    updated_at = excluded.updated_at
                """,
                (node_id, node_type, label, tenant_id, raw_props, now),
            )
        else:
            cursor.execute(
                """
                INSERT INTO attack_graph_nodes (node_id, node_type, label, tenant_id, properties, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    node_type = excluded.node_type,
                    label = excluded.label,
                    tenant_id = excluded.tenant_id,
                    properties = excluded.properties,
                    updated_at = excluded.updated_at
                """,
                (node_id, node_type, label, tenant_id, raw_props, now),
            )
        conn.commit()


def save_graph_edge(edge_id: str, source_id: str, target_id: str, relationship_type: str,
                    confidence: float, rationale: str, supporting_event_ids: list[int]) -> None:
    now = datetime.now(timezone.utc).isoformat()
    raw_ev = json.dumps(supporting_event_ids)
    with get_connection() as conn:
        cursor = conn.cursor()
        if conn.is_postgres:
            cursor.execute(
                """
                INSERT INTO attack_graph_edges (edge_id, source_id, target_id, relationship_type, confidence, rationale, supporting_event_ids, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (edge_id) DO UPDATE SET
                    confidence = excluded.confidence,
                    rationale = excluded.rationale,
                    supporting_event_ids = excluded.supporting_event_ids,
                    updated_at = excluded.updated_at
                """,
                (edge_id, source_id, target_id, relationship_type, float(confidence), rationale, raw_ev, now),
            )
        else:
            cursor.execute(
                """
                INSERT INTO attack_graph_edges (edge_id, source_id, target_id, relationship_type, confidence, rationale, supporting_event_ids, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(edge_id) DO UPDATE SET
                    confidence = excluded.confidence,
                    rationale = excluded.rationale,
                    supporting_event_ids = excluded.supporting_event_ids,
                    updated_at = excluded.updated_at
                """,
                (edge_id, source_id, target_id, relationship_type, float(confidence), rationale, raw_ev, now),
            )
        conn.commit()


def get_persisted_graph_elements() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attack_graph_nodes")
        node_rows = cursor.fetchall()
        nodes = []
        for r in node_rows:
            d = dict(r)
            if "properties" in d and isinstance(d["properties"], str):
                try:
                    d["properties"] = json.loads(d["properties"])
                except Exception:
                    d["properties"] = {}
            nodes.append(d)

        cursor.execute("SELECT * FROM attack_graph_edges")
        edge_rows = cursor.fetchall()
        edges = []
        for r in edge_rows:
            d = dict(r)
            if "supporting_event_ids" in d and isinstance(d["supporting_event_ids"], str):
                try:
                    d["supporting_event_ids"] = json.loads(d["supporting_event_ids"])
                except Exception:
                    d["supporting_event_ids"] = []
            edges.append(d)

        return nodes, edges

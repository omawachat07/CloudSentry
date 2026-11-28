"""SQLite Database Manager for CloudSentry local-first workspaces, scans, and lifecycle."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_DEFAULT_REPO_DB = _REPO_ROOT / "cloudsentry.db"
DEFAULT_DB_PATH = (
    _DEFAULT_REPO_DB if _DEFAULT_REPO_DB.exists() else Path("cloudsentry.db")
)

SCHEMA_VERSION = 1


def utc_now_iso() -> str:
    """Returns current UTC timestamp in ISO 8601 string format."""
    return datetime.now(timezone.utc).isoformat()


class DatabaseManager:
    """Manages SQLite database connections, schema migrations, and relational queries."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self._memory_conn: Optional[sqlite3.Connection] = None
        if str(self.db_path) == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", timeout=30.0)
            self._memory_conn.row_factory = sqlite3.Row
            self._memory_conn.execute("PRAGMA foreign_keys = ON;")
        self.init_db()

    @contextmanager
    def connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Provides a context-managed SQLite connection with foreign keys and WAL mode."""
        if self._memory_conn is not None:
            try:
                yield self._memory_conn
                self._memory_conn.commit()
            except Exception:
                self._memory_conn.rollback()
                raise
            return

        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        """Initializes database schema and applies pending migrations."""
        with self.connection() as conn:
            # Migration tracking table
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                """
            )
            cur = conn.cursor()
            cur.execute("SELECT MAX(version) FROM schema_migrations;")
            row = cur.fetchone()
            current_version = row[0] if row and row[0] is not None else 0

            if current_version < 1:
                self._apply_migration_v1(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?);",
                    (utc_now_iso(),),
                )

    def _apply_migration_v1(self, conn: sqlite3.Connection) -> None:
        """Migration v1: Core tables for workspaces, scans, findings, baseline, and verifications."""
        conn.executescript(
            """
            -- Workspaces table
            CREATE TABLE IF NOT EXISTS workspaces (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                description TEXT,
                environment TEXT NOT NULL DEFAULT 'Development',
                account_alias TEXT,
                default_region TEXT DEFAULT 'us-east-1',
                created_at TEXT NOT NULL,
                last_assessment_at TEXT
            );

            -- Scans table
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                scan_type TEXT NOT NULL, -- 'TERRAFORM', 'CLOUDTRAIL', 'CORRELATED'
                created_at TEXT NOT NULL,
                input_source TEXT NOT NULL,
                uploaded_filenames TEXT, -- JSON array
                processed_count INTEGER DEFAULT 0,
                ruleset_version TEXT NOT NULL,
                findings_count INTEGER DEFAULT 0,
                findings_json TEXT, -- Full serialized findings payload
                errors_and_warnings TEXT, -- JSON array of strings
                status TEXT NOT NULL, -- 'COMPLETED', 'FAILED', 'PARTIAL'
                FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );

            -- Findings lifecycle table
            CREATE TABLE IF NOT EXISTS findings (
                fingerprint TEXT NOT NULL,
                workspace_id TEXT NOT NULL,
                first_scan_id TEXT NOT NULL,
                last_scan_id TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                resource_address TEXT NOT NULL,
                source_file TEXT NOT NULL,
                line_start INTEGER,
                line_end INTEGER,
                evidence_text TEXT,
                status TEXT NOT NULL DEFAULT 'OPEN', -- 'OPEN', 'IN_PROGRESS', 'ACCEPTED_RISK', 'FIXED_VERIFIED', 'REOPENED'
                owner TEXT,
                notes TEXT,
                due_date TEXT,
                accepted_risk_reason TEXT,
                first_detected_at TEXT NOT NULL,
                last_detected_at TEXT NOT NULL,
                PRIMARY KEY (workspace_id, fingerprint),
                FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );

            -- Finding status history audit log
            CREATE TABLE IF NOT EXISTS finding_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                workspace_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                scan_id TEXT,
                old_status TEXT,
                new_status TEXT NOT NULL,
                changed_by TEXT DEFAULT 'Analyst',
                notes TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (workspace_id, fingerprint) REFERENCES findings(workspace_id, fingerprint) ON DELETE CASCADE
            );

            -- Baseline profiles table
            CREATE TABLE IF NOT EXISTS baselines (
                workspace_id TEXT PRIMARY KEY,
                profile_name TEXT NOT NULL,
                allowed_regions TEXT NOT NULL, -- JSON array
                allowed_principals TEXT NOT NULL, -- JSON array
                allowed_roles TEXT NOT NULL, -- JSON array
                sensitive_unapproved_actions TEXT NOT NULL, -- JSON array
                max_sequence_window_minutes INTEGER DEFAULT 60,
                is_configured INTEGER DEFAULT 1,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );

            -- Remediation verification records table
            CREATE TABLE IF NOT EXISTS remediation_verifications (
                id TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                original_scan_id TEXT NOT NULL,
                remediated_scan_id TEXT,
                finding_fingerprint TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                resource_address TEXT NOT NULL,
                status TEXT NOT NULL, -- 'FIXED_VERIFIED', 'STILL_PRESENT', 'NOT_EVALUATED', 'REGRESSION_DETECTED'
                evidence TEXT,
                diff_summary TEXT,
                verified_at TEXT NOT NULL,
                FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
            );

            -- Enforce finding_history append-only immutability
            CREATE TRIGGER IF NOT EXISTS prevent_finding_history_update
            BEFORE UPDATE ON finding_history
            BEGIN
                SELECT RAISE(ABORT, 'finding_history records are immutable and cannot be updated');
            END;

            CREATE TRIGGER IF NOT EXISTS prevent_finding_history_delete
            BEFORE DELETE ON finding_history
            WHEN (SELECT COUNT(*) FROM findings WHERE workspace_id = OLD.workspace_id AND fingerprint = OLD.fingerprint) > 0
            BEGIN
                SELECT RAISE(ABORT, 'finding_history records are immutable and cannot be deleted');
            END;
            """
        )
        # Pre-seed default workspaces if table is empty
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM workspaces;")
        if cur.fetchone()[0] == 0:
            default_ws = [
                (
                    str(uuid.uuid4()),
                    "Personal AWS Lab",
                    "Local experimentation and security sandbox testing environment.",
                    "Lab",
                    "aws-lab-sandbox",
                    "us-east-1",
                    utc_now_iso(),
                ),
                (
                    str(uuid.uuid4()),
                    "Production Environment",
                    "Core production cloud infrastructure and audit log assessments.",
                    "Production",
                    "prod-primary-aws",
                    "us-east-1",
                    utc_now_iso(),
                ),
                (
                    str(uuid.uuid4()),
                    "Development Environment",
                    "Pre-production development stacks and infrastructure testing.",
                    "Development",
                    "dev-staging-aws",
                    "us-west-2",
                    utc_now_iso(),
                ),
                (
                    str(uuid.uuid4()),
                    "Client Assessment",
                    "Isolated audit workspace for client-provided configuration reviews.",
                    "Assessment",
                    "client-audit-01",
                    "us-east-1",
                    utc_now_iso(),
                ),
            ]
            conn.executemany(
                """
                INSERT INTO workspaces (id, name, description, environment, account_alias, default_region, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                default_ws,
            )

    # -------------------------------------------------------------------------
    # Workspace Operations
    # -------------------------------------------------------------------------
    def create_workspace(
        self,
        name: str,
        description: str = "",
        environment: str = "Development",
        account_alias: Optional[str] = None,
        default_region: str = "us-east-1",
    ) -> Dict[str, Any]:
        """Creates a new workspace."""
        ws_id = str(uuid.uuid4())
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO workspaces (id, name, description, environment, account_alias, default_region, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    ws_id,
                    name.strip(),
                    description.strip(),
                    environment.strip(),
                    account_alias.strip() if account_alias else None,
                    default_region.strip(),
                    now,
                ),
            )
        return self.get_workspace(ws_id)  # type: ignore

    def get_workspace(self, workspace_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a workspace by its unique ID."""
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM workspaces WHERE id = ?;", (workspace_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def get_workspace_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """Retrieves a workspace by its name."""
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM workspaces WHERE name = ?;", (name.strip(),))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_workspaces(self) -> List[Dict[str, Any]]:
        """Lists all workspaces ordered by creation date."""
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM workspaces ORDER BY created_at ASC;")
            return [dict(r) for r in cur.fetchall()]

    def update_workspace(
        self,
        workspace_id: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
        environment: Optional[str] = None,
        account_alias: Optional[str] = None,
        default_region: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Updates workspace metadata."""
        fields = []
        values = []
        if name is not None:
            fields.append("name = ?")
            values.append(name.strip())
        if description is not None:
            fields.append("description = ?")
            values.append(description.strip())
        if environment is not None:
            fields.append("environment = ?")
            values.append(environment.strip())
        if account_alias is not None:
            fields.append("account_alias = ?")
            values.append(account_alias.strip())
        if default_region is not None:
            fields.append("default_region = ?")
            values.append(default_region.strip())

        if not fields:
            return self.get_workspace(workspace_id)

        values.append(workspace_id)
        sql = f"UPDATE workspaces SET {', '.join(fields)} WHERE id = ?;"
        with self.connection() as conn:
            conn.execute(sql, values)
        return self.get_workspace(workspace_id)

    def delete_workspace(self, workspace_id: str) -> bool:
        """Deletes a workspace and its associated scans/findings."""
        with self.connection() as conn:
            cur = conn.execute("DELETE FROM workspaces WHERE id = ?;", (workspace_id,))
            return cur.rowcount > 0

    # -------------------------------------------------------------------------
    # Scan Records Operations
    # -------------------------------------------------------------------------
    def record_scan(
        self,
        workspace_id: str,
        scan_type: str,
        input_source: str,
        uploaded_filenames: List[str],
        processed_count: int,
        ruleset_version: str,
        findings: List[Dict[str, Any]],
        errors_and_warnings: Optional[List[str]] = None,
        status: str = "COMPLETED",
        scan_id: Optional[str] = None,
    ) -> str:
        """Records an independently identifiable scan record."""
        sid = (
            scan_id
            or f"scan-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        )
        now = utc_now_iso()
        errs = errors_and_warnings or []

        if status not in ("COMPLETED", "FAILED", "PARTIAL"):
            raise ValueError(
                f"Invalid scan status '{status}'. Must be one of: 'COMPLETED', 'FAILED', 'PARTIAL'."
            )

        if self.get_workspace(workspace_id) is None:
            raise ValueError(f"Workspace with ID '{workspace_id}' does not exist.")

        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, workspace_id, scan_type, created_at, input_source,
                    uploaded_filenames, processed_count, ruleset_version,
                    findings_count, findings_json, errors_and_warnings, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    sid,
                    workspace_id,
                    scan_type,
                    now,
                    input_source,
                    json.dumps(uploaded_filenames),
                    processed_count,
                    ruleset_version,
                    len(findings),
                    json.dumps(findings),
                    json.dumps(errs),
                    status,
                ),
            )
            # Update workspace last_assessment_at
            conn.execute(
                "UPDATE workspaces SET last_assessment_at = ? WHERE id = ?;",
                (now, workspace_id),
            )

        # Sync lifecycle findings only for completed preventative Terraform scans
        if (
            scan_type in ("TERRAFORM", "CORRELATED")
            and findings
            and status == "COMPLETED"
        ):
            self.sync_scan_findings(workspace_id, sid, findings)

        return sid

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single scan record with parsed JSON fields."""
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM scans WHERE id = ?;", (scan_id,))
            row = cur.fetchone()
            if not row:
                return None
            data = dict(row)
            data["uploaded_filenames"] = json.loads(data["uploaded_filenames"] or "[]")
            data["findings"] = json.loads(data["findings_json"] or "[]")
            data["errors_and_warnings"] = json.loads(
                data["errors_and_warnings"] or "[]"
            )
            return data

    def list_scans(
        self,
        workspace_id: Optional[str] = None,
        scan_type: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Lists scan records with optional workspace and scan_type filtering."""
        query = "SELECT id, workspace_id, scan_type, created_at, input_source, uploaded_filenames, processed_count, ruleset_version, findings_count, status FROM scans"
        conditions = []
        params: List[Any] = []
        if workspace_id:
            conditions.append("workspace_id = ?")
            params.append(workspace_id)
        if scan_type:
            conditions.append("scan_type = ?")
            params.append(scan_type)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY created_at DESC LIMIT ?;"
        params.append(limit)

        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            results = []
            for row in cur.fetchall():
                item = dict(row)
                item["uploaded_filenames"] = json.loads(
                    item["uploaded_filenames"] or "[]"
                )
                results.append(item)
            return results

    # -------------------------------------------------------------------------
    # Finding Lifecycle Operations
    # -------------------------------------------------------------------------
    @staticmethod
    def compute_fingerprint(rule_id: str, resource_address: str) -> str:
        """Computes deterministic finding fingerprint based on rule ID and resource address."""
        raw = f"{rule_id.strip()}::{resource_address.strip()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def sync_scan_findings(
        self, workspace_id: str, scan_id: str, raw_findings: List[Dict[str, Any]]
    ) -> None:
        """Synchronizes findings from a new scan into the finding lifecycle repository."""
        now = utc_now_iso()
        seen_fingerprints = set()

        with self.connection() as conn:
            for f in raw_findings:
                rule_id = f.get("rule_id", "UNKNOWN")
                res_addr = (
                    f.get("resource_address") or f.get("affected_resource") or "unknown"
                )
                fingerprint = self.compute_fingerprint(rule_id, res_addr)
                seen_fingerprints.add(fingerprint)

                # Check if finding already exists in this workspace
                cur = conn.cursor()
                cur.execute(
                    "SELECT status FROM findings WHERE workspace_id = ? AND fingerprint = ?;",
                    (workspace_id, fingerprint),
                )
                row = cur.fetchone()

                if row:
                    prev_status = row[0]
                    new_status = prev_status
                    # If finding was previously marked FIXED_VERIFIED, reopen it because it reappeared
                    if prev_status == "FIXED_VERIFIED":
                        new_status = "REOPENED"
                        conn.execute(
                            """
                            INSERT INTO finding_history (workspace_id, fingerprint, scan_id, old_status, new_status, notes, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?);
                            """,
                            (
                                workspace_id,
                                fingerprint,
                                scan_id,
                                prev_status,
                                new_status,
                                "Finding reappeared in subsequent scan.",
                                now,
                            ),
                        )

                    conn.execute(
                        """
                        UPDATE findings SET
                            last_scan_id = ?,
                            last_detected_at = ?,
                            status = ?,
                            evidence_text = ?,
                            source_file = ?,
                            line_start = ?,
                            line_end = ?
                        WHERE workspace_id = ? AND fingerprint = ?;
                        """,
                        (
                            scan_id,
                            now,
                            new_status,
                            f.get("evidence_text", ""),
                            f.get("source_file", ""),
                            f.get("line_start"),
                            f.get("line_end"),
                            workspace_id,
                            fingerprint,
                        ),
                    )
                else:
                    # New finding
                    conn.execute(
                        """
                        INSERT INTO findings (
                            fingerprint, workspace_id, first_scan_id, last_scan_id,
                            rule_id, rule_name, severity, category, resource_address,
                            source_file, line_start, line_end, evidence_text,
                            status, first_detected_at, last_detected_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?);
                        """,
                        (
                            fingerprint,
                            workspace_id,
                            scan_id,
                            scan_id,
                            rule_id,
                            f.get("rule_name", rule_id),
                            f.get("severity", "MEDIUM"),
                            f.get("category", "STORAGE"),
                            res_addr,
                            f.get("source_file", ""),
                            f.get("line_start"),
                            f.get("line_end"),
                            f.get("evidence_text", ""),
                            now,
                            now,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO finding_history (workspace_id, fingerprint, scan_id, old_status, new_status, notes, created_at)
                        VALUES (?, ?, ?, NULL, 'OPEN', 'Initial discovery by automated scan.', ?);
                        """,
                        (workspace_id, fingerprint, scan_id, now),
                    )

    def update_finding_status(
        self,
        workspace_id: str,
        fingerprint: str,
        new_status: str,
        notes: Optional[str] = None,
        owner: Optional[str] = None,
        accepted_risk_reason: Optional[str] = None,
        due_date: Optional[str] = None,
        changed_by: str = "Analyst",
    ) -> bool:
        """Updates finding lifecycle status, owner, risk justification, and audit history."""
        valid_statuses = {
            "OPEN",
            "IN_PROGRESS",
            "ACCEPTED_RISK",
            "FIXED_VERIFIED",
            "REOPENED",
        }
        if new_status not in valid_statuses:
            raise ValueError(
                f"Invalid finding status '{new_status}'. Allowed statuses: {sorted(valid_statuses)}"
            )

        if new_status == "ACCEPTED_RISK" and not (
            accepted_risk_reason and accepted_risk_reason.strip()
        ):
            raise ValueError(
                "Transitioning finding status to ACCEPTED_RISK requires a non-empty accepted_risk_reason justification."
            )

        now = utc_now_iso()
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "SELECT status, notes, owner FROM findings WHERE workspace_id = ? AND fingerprint = ?;",
                (workspace_id, fingerprint),
            )
            row = cur.fetchone()
            if not row:
                return False

            old_status = row[0]
            existing_notes = row[1] or ""

            updated_notes = existing_notes
            if notes:
                timestamp_prefix = f"[{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} - {changed_by}]:"
                updated_notes = f"{updated_notes}\n{timestamp_prefix} {notes}".strip()

            conn.execute(
                """
                UPDATE findings SET
                    status = ?,
                    owner = COALESCE(?, owner),
                    notes = ?,
                    accepted_risk_reason = COALESCE(?, accepted_risk_reason),
                    due_date = COALESCE(?, due_date)
                WHERE workspace_id = ? AND fingerprint = ?;
                """,
                (
                    new_status,
                    owner,
                    updated_notes,
                    accepted_risk_reason,
                    due_date,
                    workspace_id,
                    fingerprint,
                ),
            )

            # Record in history if status changed or notes added
            if old_status != new_status or notes:
                conn.execute(
                    """
                    INSERT INTO finding_history (
                        workspace_id, fingerprint, scan_id, old_status, new_status,
                        changed_by, notes, created_at
                    ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?);
                    """,
                    (
                        workspace_id,
                        fingerprint,
                        old_status,
                        new_status,
                        changed_by,
                        notes,
                        now,
                    ),
                )
            return True

    def get_findings(
        self,
        workspace_id: str,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieves findings for a workspace with optional filters."""
        query = "SELECT * FROM findings WHERE workspace_id = ?"
        params: List[Any] = [workspace_id]

        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if rule_id:
            query += " AND rule_id = ?"
            params.append(rule_id)

        query += " ORDER BY CASE severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END, first_detected_at DESC;"

        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            return [dict(r) for r in cur.fetchall()]

    def get_finding_history(
        self, workspace_id: str, fingerprint: str
    ) -> List[Dict[str, Any]]:
        """Retrieves audit trail history for a specific finding."""
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT * FROM finding_history
                WHERE workspace_id = ? AND fingerprint = ?
                ORDER BY created_at ASC;
                """,
                (workspace_id, fingerprint),
            )
            return [dict(r) for r in cur.fetchall()]

    # -------------------------------------------------------------------------
    # Baseline Profile Operations
    # -------------------------------------------------------------------------
    def get_baseline(self, workspace_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves baseline profile configuration for a workspace."""
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "SELECT * FROM baselines WHERE workspace_id = ?;", (workspace_id,)
            )
            row = cur.fetchone()
            if not row:
                return None
            data = dict(row)
            data["allowed_regions"] = json.loads(data["allowed_regions"] or "[]")
            data["allowed_principals"] = json.loads(data["allowed_principals"] or "[]")
            data["allowed_roles"] = json.loads(data["allowed_roles"] or "[]")
            data["sensitive_unapproved_actions"] = json.loads(
                data["sensitive_unapproved_actions"] or "[]"
            )
            data["is_configured"] = bool(data["is_configured"])
            return data

    def save_baseline(
        self,
        workspace_id: str,
        profile_name: str,
        allowed_regions: List[str],
        allowed_principals: List[str],
        allowed_roles: List[str],
        sensitive_unapproved_actions: List[str],
        max_sequence_window_minutes: int = 60,
        is_configured: bool = True,
    ) -> Dict[str, Any]:
        """Saves or updates workspace baseline profile."""
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO baselines (
                    workspace_id, profile_name, allowed_regions, allowed_principals,
                    allowed_roles, sensitive_unapproved_actions, max_sequence_window_minutes,
                    is_configured, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(workspace_id) DO UPDATE SET
                    profile_name = excluded.profile_name,
                    allowed_regions = excluded.allowed_regions,
                    allowed_principals = excluded.allowed_principals,
                    allowed_roles = excluded.allowed_roles,
                    sensitive_unapproved_actions = excluded.sensitive_unapproved_actions,
                    max_sequence_window_minutes = excluded.max_sequence_window_minutes,
                    is_configured = excluded.is_configured,
                    updated_at = excluded.updated_at;
                """,
                (
                    workspace_id,
                    profile_name.strip(),
                    json.dumps(allowed_regions),
                    json.dumps(allowed_principals),
                    json.dumps(allowed_roles),
                    json.dumps(sensitive_unapproved_actions),
                    max_sequence_window_minutes,
                    1 if is_configured else 0,
                    now,
                ),
            )
        return self.get_baseline(workspace_id)  # type: ignore

    # -------------------------------------------------------------------------
    # Remediation Verification Operations
    # -------------------------------------------------------------------------
    def record_verification(
        self,
        workspace_id: str,
        original_scan_id: str,
        remediated_scan_id: Optional[str],
        finding_fingerprint: str,
        rule_id: str,
        resource_address: str,
        status: str,
        evidence: str = "",
        diff_summary: str = "",
    ) -> str:
        """Records an independent remediation verification result."""
        verif_id = f"verif-{uuid.uuid4().hex[:8]}"
        now = utc_now_iso()
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO remediation_verifications (
                    id, workspace_id, original_scan_id, remediated_scan_id,
                    finding_fingerprint, rule_id, resource_address,
                    status, evidence, diff_summary, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    verif_id,
                    workspace_id,
                    original_scan_id,
                    remediated_scan_id,
                    finding_fingerprint,
                    rule_id,
                    resource_address,
                    status,
                    evidence,
                    diff_summary,
                    now,
                ),
            )
            # If confirmed FIXED_VERIFIED, update finding status
            if status == "FIXED_VERIFIED":
                conn.execute(
                    """
                    UPDATE findings SET status = 'FIXED_VERIFIED'
                    WHERE workspace_id = ? AND fingerprint = ?;
                    """,
                    (workspace_id, finding_fingerprint),
                )
                conn.execute(
                    """
                    INSERT INTO finding_history (workspace_id, fingerprint, scan_id, old_status, new_status, notes, created_at)
                    VALUES (?, ?, ?, 'OPEN', 'FIXED_VERIFIED', 'Verified fixed by re-evaluating remediated configuration.', ?);
                    """,
                    (workspace_id, finding_fingerprint, remediated_scan_id, now),
                )
        return verif_id

    def list_verifications(self, workspace_id: str) -> List[Dict[str, Any]]:
        """Lists remediation verification results for a workspace."""
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT * FROM remediation_verifications
                WHERE workspace_id = ?
                ORDER BY verified_at DESC;
                """,
                (workspace_id,),
            )
            return [dict(r) for r in cur.fetchall()]


# Global singleton instance helper
_DEFAULT_DB: Optional[DatabaseManager] = None


def get_db(db_path: str | Path = DEFAULT_DB_PATH) -> DatabaseManager:
    """Returns singleton DatabaseManager instance."""
    global _DEFAULT_DB
    if _DEFAULT_DB is None or _DEFAULT_DB.db_path != Path(db_path):
        _DEFAULT_DB = DatabaseManager(db_path)
    return _DEFAULT_DB

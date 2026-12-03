import json
import sqlite3
from pathlib import Path
from typing import List
from app.schemas.scan import ScanResult


class ScanRepository:
    def __init__(self, db_path: str) -> None:
        self.db_file = Path(db_path)
        self.db_file.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_file))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    channel TEXT NOT NULL,
                    target_preview TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    scam_category TEXT NOT NULL,
                    indicators_json TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    recommendations_json TEXT NOT NULL,
                    engine_stage TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    extracted_text_preview TEXT
                )
                """
            )
            columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
            }
            if "extracted_text_preview" not in columns:
                conn.execute("ALTER TABLE scans ADD COLUMN extracted_text_preview TEXT")
            conn.commit()

    def save_scan(self, result: ScanResult) -> ScanResult:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, channel, target_preview, risk_score, risk_level,
                    scam_category, indicators_json, explanation,
                    recommendations_json, engine_stage, created_at_utc,
                    extracted_text_preview
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.channel,
                    result.target_preview,
                    result.risk_score,
                    result.risk_level,
                    result.scam_category,
                    json.dumps(result.indicators),
                    result.explanation,
                    json.dumps(result.recommendations),
                    result.engine_stage,
                    result.created_at_utc.isoformat(),
                    result.extracted_text_preview,
                ),
            )
            conn.commit()
        return result

    def list_scans(self, limit: int = 25) -> List[ScanResult]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM scans
                ORDER BY created_at_utc DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        results: List[ScanResult] = []
        for row in rows:
            results.append(
                ScanResult(
                    scan_id=row["scan_id"],
                    channel=row["channel"],
                    target_preview=row["target_preview"],
                    risk_score=row["risk_score"],
                    risk_level=row["risk_level"],
                    scam_category=row["scam_category"],
                    indicators=json.loads(row["indicators_json"]),
                    explanation=row["explanation"],
                    recommendations=json.loads(row["recommendations_json"]),
                    engine_stage=row["engine_stage"],
                    created_at_utc=row["created_at_utc"],
                    extracted_text_preview=row["extracted_text_preview"],
                )
            )
        return results

    def delete_scan(self, scan_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            conn.commit()
            return cur.rowcount > 0

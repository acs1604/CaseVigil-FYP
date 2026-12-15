
CREATE TABLE IF NOT EXISTS virustotal_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    evidence_id INTEGER NOT NULL,

    sha256_hash TEXT NOT NULL,

    status TEXT NOT NULL
        CHECK (
            status IN (
                'NOT_FOUND',
                'NO_ANALYSIS',
                'NO_DETECTIONS',
                'SUSPICIOUS_DETECTIONS',
                'MALICIOUS_DETECTIONS'
            )
        ),

    malicious_count INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    harmless_count INTEGER NOT NULL DEFAULT 0,
    undetected_count INTEGER NOT NULL DEFAULT 0,

    last_analysis_date INTEGER,

    checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (evidence_id)
        REFERENCES evidence(id)
);

CREATE INDEX IF NOT EXISTS idx_virustotal_scans_evidence
ON virustotal_scans(evidence_id, checked_at DESC);


-- VirusTotal public file submission records
-- Consent must be explicit and linked to an evidence file.

CREATE TABLE IF NOT EXISTS virustotal_submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    evidence_id INTEGER NOT NULL UNIQUE,

    authorized_by INTEGER NOT NULL,

    consent_recorded_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (
            status IN (
                'PENDING',
                'SUBMITTING',
                'QUEUED',
                'COMPLETED',
                'FAILED'
            )
        ),

    analysis_id TEXT,

    submitted_at TEXT,

    completed_at TEXT,

    error_message TEXT,

    updated_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (evidence_id)
        REFERENCES evidence(id),

    FOREIGN KEY (authorized_by)
        REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS
idx_virustotal_submissions_status
ON virustotal_submissions(status);

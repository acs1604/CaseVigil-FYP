
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    incident_id INTEGER NOT NULL,
    uploaded_by INTEGER NOT NULL,

    original_filename TEXT NOT NULL,
    storage_key TEXT NOT NULL UNIQUE,

    file_type TEXT NOT NULL,
    file_size INTEGER NOT NULL
        CHECK (file_size > 0),

    sha256_hash TEXT NOT NULL
        CHECK (length(sha256_hash) = 64),

    uploaded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (incident_id)
        REFERENCES incidents(id),

    FOREIGN KEY (uploaded_by)
        REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_evidence_incident
ON evidence(incident_id);

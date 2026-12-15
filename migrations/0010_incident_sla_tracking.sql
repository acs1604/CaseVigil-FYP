
-- CyberShield V2
-- Migration 0010: Incident SLA Tracking

CREATE TABLE IF NOT EXISTS incident_slas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    incident_id INTEGER NOT NULL UNIQUE,

    severity TEXT NOT NULL
        CHECK (
            severity IN (
                'LOW',
                'MEDIUM',
                'HIGH',
                'CRITICAL'
            )
        ),

    -- Allowed resolution time in minutes
    target_minutes INTEGER NOT NULL
        CHECK (target_minutes > 0),

    -- UTC timestamps
    started_at TEXT NOT NULL,

    deadline_at TEXT NOT NULL,

    -- Populated when the incident is resolved
    resolved_at TEXT DEFAULT NULL,

    created_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    updated_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (incident_id)
        REFERENCES incidents(id)
);

-- Supports deadline monitoring and SLA reports
CREATE INDEX IF NOT EXISTS
idx_incident_slas_deadline
ON incident_slas(deadline_at);

CREATE INDEX IF NOT EXISTS
idx_incident_slas_resolved
ON incident_slas(resolved_at);

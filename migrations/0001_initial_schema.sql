
-- CyberShield V2 Database Schema
-- Initial incident management tables

PRAGMA foreign_keys = ON;

-- Application users
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    auth_user_id TEXT UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'REPORTER'
        CHECK (role IN ('REPORTER', 'ANALYST', 'RESPONDER')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Cybersecurity incidents
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_number TEXT NOT NULL UNIQUE,
    reporter_id INTEGER NOT NULL,
    assigned_responder_id INTEGER,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    incident_date TEXT,
    affected_asset TEXT,
    observed_impact TEXT,
    actions_taken TEXT,
    status TEXT NOT NULL DEFAULT 'SUBMITTED'
        CHECK (
            status IN (
                'SUBMITTED',
                'UNDER_REVIEW',
                'ASSIGNED',
                'UNDER_INVESTIGATION',
                'RESOLVED',
                'CLOSED'
            )
        ),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (reporter_id) REFERENCES users(id),
    FOREIGN KEY (assigned_responder_id) REFERENCES users(id)
);

-- Risk assessments
CREATE TABLE IF NOT EXISTS risk_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    analyst_id INTEGER NOT NULL,
    asset_criticality TEXT NOT NULL,
    credential_exposure INTEGER NOT NULL DEFAULT 0,
    sensitive_information_exposure INTEGER NOT NULL DEFAULT 0,
    operational_disruption INTEGER NOT NULL DEFAULT 0,
    threat_active INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL,
    suggested_severity TEXT NOT NULL,
    confirmed_severity TEXT NOT NULL,
    override_reason TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(id),
    FOREIGN KEY (analyst_id) REFERENCES users(id)
);

-- Investigation records
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    responder_id INTEGER NOT NULL,
    root_cause TEXT,
    findings TEXT,
    containment_actions TEXT,
    recovery_actions TEXT,
    resolution_notes TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(id),
    FOREIGN KEY (responder_id) REFERENCES users(id)
);

-- Audit logging
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    incident_id INTEGER,
    action TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_incidents_reporter
ON incidents(reporter_id);

CREATE INDEX IF NOT EXISTS idx_incidents_status
ON incidents(status);

CREATE INDEX IF NOT EXISTS idx_incidents_responder
ON incidents(assigned_responder_id);

CREATE INDEX IF NOT EXISTS idx_risk_incident
ON risk_assessments(incident_id);

CREATE INDEX IF NOT EXISTS idx_investigations_incident
ON investigations(incident_id);

CREATE INDEX IF NOT EXISTS idx_audit_incident
ON audit_logs(incident_id);

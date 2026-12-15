ALTER TABLE evidence
ADD COLUMN visibility TEXT NOT NULL DEFAULT 'INTERNAL'
CHECK (visibility IN ('SHARED', 'INTERNAL'));

CREATE INDEX IF NOT EXISTS idx_evidence_incident_visibility
ON evidence (incident_id, visibility);

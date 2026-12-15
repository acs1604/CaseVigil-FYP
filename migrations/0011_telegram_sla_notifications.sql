
-- CaseVigil: Telegram SLA Notification History
-- Migration 0011

CREATE TABLE IF NOT EXISTS sla_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    incident_id INTEGER NOT NULL,

    notification_type TEXT NOT NULL
        CHECK (
            notification_type IN (
                'APPROACHING',
                'BREACHED'
            )
        ),

    channel TEXT NOT NULL DEFAULT 'TELEGRAM',

    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (
            status IN (
                'PENDING',
                'SENDING',
                'SENT',
                'FAILED'
            )
        ),

    attempts INTEGER NOT NULL DEFAULT 0,

    telegram_message_id INTEGER,

    error_message TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    sent_at TEXT,

    FOREIGN KEY (incident_id)
        REFERENCES incidents(id)
        ON DELETE CASCADE,

    UNIQUE (
        incident_id,
        notification_type,
        channel
    )
);

CREATE INDEX IF NOT EXISTS idx_sla_notifications_status
ON sla_notifications(status);

CREATE INDEX IF NOT EXISTS idx_sla_notifications_incident
ON sla_notifications(incident_id);


-- CyberShield administrator permissions
-- Separate from REPORTER, ANALYST and RESPONDER roles.

CREATE TABLE IF NOT EXISTS admin_users (
    auth_user_id TEXT PRIMARY KEY NOT NULL,
    granted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (auth_user_id)
        REFERENCES "user"(id)
        ON DELETE CASCADE
);

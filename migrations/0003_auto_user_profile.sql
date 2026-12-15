
-- Automatically create a CyberShield profile
-- whenever Better Auth creates a new user.

CREATE TRIGGER IF NOT EXISTS trg_auto_user_profile
AFTER INSERT ON "user"
FOR EACH ROW
BEGIN
    INSERT INTO users (
        auth_user_id,
        full_name,
        email,
        role,
        is_active
    )
    VALUES (
        NEW.id,
        NEW.name,
        NEW.email,
        'REPORTER',
        1
    );
END;

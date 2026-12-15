
ALTER TABLE investigations
ADD COLUMN public_resolution_summary TEXT;

ALTER TABLE investigations
ADD COLUMN resolution_summary_approved INTEGER NOT NULL DEFAULT 0
CHECK (resolution_summary_approved IN (0, 1));

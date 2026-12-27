-- ruleid: migration-not-idempotent
CREATE TABLE thread (id UUID PRIMARY KEY);
-- ok: migration-not-idempotent
CREATE TABLE IF NOT EXISTS thread (id UUID PRIMARY KEY);
-- ruleid: migration-not-idempotent
ALTER TABLE thread ADD COLUMN title TEXT;
-- ok: migration-not-idempotent
ALTER TABLE thread ADD COLUMN IF NOT EXISTS title TEXT;
-- ruleid: migration-not-idempotent
CREATE UNIQUE INDEX one_draft ON thread (id);
-- ok: migration-not-idempotent
CREATE UNIQUE INDEX IF NOT EXISTS one_draft ON thread (id);
-- ruleid: timestamp-without-time-zone
ALTER TABLE thread ADD COLUMN IF NOT EXISTS seen_at TIMESTAMP;
-- ok: timestamp-without-time-zone
ALTER TABLE thread ADD COLUMN IF NOT EXISTS seen_at TIMESTAMPTZ;

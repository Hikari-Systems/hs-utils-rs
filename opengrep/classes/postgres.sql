-- ruleid: migration-without-lock-timeout
ALTER TABLE thread ADD COLUMN note TEXT;
-- ruleid: migration-breaks-running-version, migration-without-lock-timeout
ALTER TABLE thread DROP COLUMN title;
-- ruleid: migration-breaks-running-version, migration-without-lock-timeout
ALTER TABLE thread ADD COLUMN kind TEXT NOT NULL;
SET LOCAL lock_timeout = '10s';
-- ok: migration-without-lock-timeout, migration-breaks-running-version
ALTER TABLE thread ADD COLUMN state TEXT NOT NULL DEFAULT 'open';

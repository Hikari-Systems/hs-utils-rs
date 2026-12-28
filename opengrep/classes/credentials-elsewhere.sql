-- ruleid: credential-column
ALTER TABLE bot ADD COLUMN api_key TEXT;
-- ok: credential-column
ALTER TABLE bot ADD COLUMN api_key_secret_id UUID;

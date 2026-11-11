DROP TABLE IF EXISTS goauth_passkeys;
ALTER TABLE goauth_one_time_tokens DROP COLUMN IF EXISTS data;

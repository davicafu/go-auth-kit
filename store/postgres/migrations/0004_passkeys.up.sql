-- State of a flow held between its two steps, such as a passkey ceremony's
-- challenge. NULL for email tokens, so existing rows keep working.
ALTER TABLE goauth_one_time_tokens ADD COLUMN data bytea;

CREATE TABLE goauth_passkeys (
    id           bytea       PRIMARY KEY, -- the WebAuthn credential ID
    user_id      text        NOT NULL,
    data         bytea       NOT NULL,    -- the credential record, opaque to goauth
    created_at   timestamptz NOT NULL,
    last_used_at timestamptz              -- NULL until the first sign-in
);

CREATE INDEX goauth_passkeys_user_id_idx ON goauth_passkeys (user_id);

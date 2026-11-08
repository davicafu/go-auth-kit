CREATE TABLE goauth_one_time_tokens (
    id_hash    text        PRIMARY KEY,
    purpose    text        NOT NULL,
    user_id    text        NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX goauth_one_time_tokens_user_purpose ON goauth_one_time_tokens (user_id, purpose);

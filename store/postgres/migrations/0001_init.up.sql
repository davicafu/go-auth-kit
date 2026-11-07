-- goauth schema. Tables are prefixed goauth_ so they never collide with the
-- application's own tables. user_id columns have no foreign key to
-- goauth_users, so the same tables work when users live in the application
-- (external-identity mode).

CREATE TABLE goauth_users (
    id            text PRIMARY KEY,
    email         text NOT NULL UNIQUE, -- lowercased by goauth before storage
    password_hash text NOT NULL,
    created_at    timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL,
    disabled_at   timestamptz
);

CREATE TABLE goauth_sessions (
    id_hash      text PRIMARY KEY, -- SHA-256 of the session ID; the raw ID is never stored
    user_id      text NOT NULL,
    created_at   timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    user_agent   text NOT NULL,
    ip           text NOT NULL
);
CREATE INDEX goauth_sessions_user_id_idx ON goauth_sessions (user_id);
CREATE INDEX goauth_sessions_expires_at_idx ON goauth_sessions (expires_at);

CREATE TABLE goauth_refresh_tokens (
    id_hash    text PRIMARY KEY, -- SHA-256 of the token; the raw token is never stored
    user_id    text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    user_agent text NOT NULL,
    ip         text NOT NULL
);
CREATE INDEX goauth_refresh_tokens_user_id_idx ON goauth_refresh_tokens (user_id);
CREATE INDEX goauth_refresh_tokens_expires_at_idx ON goauth_refresh_tokens (expires_at);

CREATE TABLE goauth_user_roles (
    user_id text NOT NULL,
    role    text NOT NULL,
    PRIMARY KEY (user_id, role)
);

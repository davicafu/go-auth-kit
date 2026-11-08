CREATE TABLE goauth_oauth_identities (
    provider   text        NOT NULL, -- OAuthProvider.Name, for example 'github'
    subject    text        NOT NULL, -- the provider's stable user ID
    user_id    text        NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (provider, subject)
);

CREATE INDEX goauth_oauth_identities_user_id_idx ON goauth_oauth_identities (user_id);

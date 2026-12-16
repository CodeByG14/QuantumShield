-- Users table for email/password and Google OAuth accounts.
-- Sessions are upgraded to link to a real user identity.

CREATE TABLE users (
    user_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email       VARCHAR(320) NOT NULL UNIQUE,
    display_name VARCHAR(120),
    password_hash TEXT,          -- NULL for Google-only accounts
    google_id   TEXT UNIQUE,     -- NULL for email/password-only accounts
    avatar_url  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (password_hash IS NOT NULL OR google_id IS NOT NULL),
    CHECK (email = lower(trim(email))),
    CHECK (display_name IS NULL OR length(trim(display_name)) > 0)
);

CREATE INDEX idx_users_email      ON users (email);
CREATE INDEX idx_users_google_id  ON users (google_id) WHERE google_id IS NOT NULL;
CREATE INDEX idx_users_updated_at ON users (updated_at DESC);

-- Link sessions to a user. Existing anonymous sessions keep user_id = NULL
-- and continue working until they expire naturally.
ALTER TABLE local_sessions
    ADD COLUMN user_id UUID REFERENCES users(user_id) ON DELETE CASCADE;

CREATE INDEX idx_local_sessions_user_id
    ON local_sessions (user_id) WHERE user_id IS NOT NULL;

COMMENT ON TABLE users IS
    'Registered user accounts; supports email/password and Google OAuth.';
COMMENT ON COLUMN users.password_hash IS
    'bcrypt hash; NULL for Google-only accounts. Never store raw passwords.';
COMMENT ON COLUMN users.google_id IS
    'Google sub claim; NULL for email/password-only accounts.';
COMMENT ON COLUMN local_sessions.user_id IS
    'Authenticated user; NULL for legacy anonymous sessions.';

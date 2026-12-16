-- Make projects survive session deletion by owning them via user_id directly.
-- Previously projects.session_id had ON DELETE CASCADE which wiped all data on logout.

-- 1. Add user_id column to projects
ALTER TABLE projects
    ADD COLUMN user_id UUID REFERENCES users(user_id) ON DELETE SET NULL;

CREATE INDEX idx_projects_user_updated
    ON projects (user_id, updated_at DESC) WHERE user_id IS NOT NULL;

-- 2. Change projects.session_id FK from CASCADE to SET NULL
--    so deleting a session does not delete the project
ALTER TABLE projects
    DROP CONSTRAINT projects_session_id_fkey;

ALTER TABLE projects
    ADD CONSTRAINT projects_session_id_fkey
    FOREIGN KEY (session_id) REFERENCES local_sessions(session_id) ON DELETE SET NULL;

-- 3. Change local_sessions.user_id FK from CASCADE to SET NULL
--    so deleting a user does not wipe their sessions (optional safety)
ALTER TABLE local_sessions
    DROP CONSTRAINT local_sessions_user_id_fkey;

ALTER TABLE local_sessions
    ADD CONSTRAINT local_sessions_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL;

COMMENT ON COLUMN projects.user_id IS
    'Authenticated owner; set on project creation when user is logged in. Survives session deletion.';

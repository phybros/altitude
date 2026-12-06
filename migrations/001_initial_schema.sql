-- Runs unchanged on SQLite and PostgreSQL. Timestamps are Unix milliseconds.

CREATE TABLE users (
    id           TEXT PRIMARY KEY,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT,
    avatar_url   TEXT,
    created_at   BIGINT NOT NULL,
    updated_at   BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL
);

CREATE TABLE user_identities (
    user_id          TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider         TEXT NOT NULL,
    provider_subject TEXT NOT NULL,
    provider_login   TEXT,
    created_at       BIGINT NOT NULL,
    updated_at       BIGINT NOT NULL,
    last_used_at     BIGINT NOT NULL,
    PRIMARY KEY (provider, provider_subject)
);

CREATE TABLE sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at   BIGINT NOT NULL,
    expires_at   BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL
);
CREATE INDEX sessions_user_id ON sessions (user_id);

-- One row per outline item, in its owner's tree. owner_id is a user id, or
-- 'local' for the single tree used when authentication is disabled.
-- Order among siblings is `pos` (a fractional rank). `version` is the owner's
-- tree version that last changed the row; clients pull everything newer than
-- the version they last saw. Deleted rows stay as tombstones so other devices
-- learn about the delete.
CREATE TABLE nodes (
    owner_id   TEXT NOT NULL,
    id         TEXT NOT NULL,
    parent_id  TEXT,
    pos        DOUBLE PRECISION NOT NULL DEFAULT 0,
    text       TEXT NOT NULL DEFAULT '',
    done       INTEGER NOT NULL DEFAULT 0,
    collapsed  INTEGER NOT NULL DEFAULT 0,
    due        TEXT NOT NULL DEFAULT '',
    hours      DOUBLE PRECISION NOT NULL DEFAULT 0,
    energy     TEXT NOT NULL DEFAULT '',
    notes      TEXT NOT NULL DEFAULT '',
    touched    BIGINT NOT NULL DEFAULT 0,
    deleted    INTEGER NOT NULL DEFAULT 0,
    version    BIGINT NOT NULL DEFAULT 0,
    updated_by TEXT,
    PRIMARY KEY (owner_id, id)
);
CREATE INDEX nodes_owner_version ON nodes (owner_id, version);

-- One change counter per tree; created with the tree's root on first use.
CREATE TABLE tree_versions (
    owner_id TEXT PRIMARY KEY,
    version  BIGINT NOT NULL
);

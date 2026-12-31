-- +goose Up
-- One re-encoded PNG per user. The byte cap matches auth.MaxAvatarStoredBytes
-- so a direct write cannot bypass the application limit.
CREATE TABLE user_avatars (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    image bytea NOT NULL CHECK (octet_length(image) BETWEEN 1 AND 4194304),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE user_avatars;

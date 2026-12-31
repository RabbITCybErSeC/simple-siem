-- +goose Up
ALTER TABLE detection_runtime
    ADD COLUMN changed_by uuid REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN skip_before timestamptz;

CREATE TABLE detection_run_activity (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    detection_id text NOT NULL,
    window_start timestamptz NOT NULL,
    window_end timestamptz NOT NULL,
    trigger text NOT NULL CHECK (trigger IN ('SCHEDULED', 'MANUAL')),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_expires_at timestamptz NOT NULL
);
CREATE INDEX detection_run_activity_detection_lease
    ON detection_run_activity (detection_id, lease_expires_at);
CREATE INDEX detection_run_activity_lease
    ON detection_run_activity (lease_expires_at);

-- +goose Down
DROP INDEX detection_run_activity_lease;
DROP INDEX detection_run_activity_detection_lease;
DROP TABLE detection_run_activity;
ALTER TABLE detection_runtime
    DROP COLUMN skip_before,
    DROP COLUMN changed_by;

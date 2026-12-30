-- +goose Up
-- Repeated counted events increment this counter instead of writing another
-- audit_events row. The counter points at the first event, so readers can join
-- it for the selected page without rewriting append-only history.
CREATE TABLE audit_event_counters (
    event_name text NOT NULL,
    bucket_key text NOT NULL,
    audit_event_id uuid NOT NULL UNIQUE REFERENCES audit_events(id),
    occurrence_count bigint NOT NULL DEFAULT 1 CHECK (occurrence_count > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (event_name, bucket_key)
);

-- +goose Down
DROP TABLE audit_event_counters;

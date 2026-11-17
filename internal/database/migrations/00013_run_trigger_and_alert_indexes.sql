-- +goose Up
-- shortcut: plain CREATE INDEX locks alert writes while it builds; fine before
-- the first release on a populated database. A later index on a populated
-- alerts table uses CONCURRENTLY with goose's NO TRANSACTION annotation.
ALTER TABLE pipeline_runs ADD COLUMN trigger text NOT NULL DEFAULT 'SCHEDULED'
    CHECK (trigger IN ('SCHEDULED', 'MANUAL'));
ALTER TABLE detection_runs ADD COLUMN trigger text NOT NULL DEFAULT 'MANUAL'
    CHECK (trigger IN ('SCHEDULED', 'MANUAL'));
CREATE INDEX alerts_last_event_idx ON alerts (last_event_at DESC, id DESC);
CREATE INDEX alerts_created_idx ON alerts (created_at, id);
CREATE INDEX alerts_summary_prefix_idx ON alerts (lower(summary) text_pattern_ops);
CREATE INDEX alerts_previous_alert_idx ON alerts (previous_alert_id)
    WHERE previous_alert_id IS NOT NULL;
CREATE INDEX alert_evidence_alert_event_idx ON alert_evidence (alert_id, event_time, source_key_hash);
CREATE INDEX detection_runs_detection_started ON detection_runs (detection_id, started_at DESC);

-- +goose Down
DROP INDEX detection_runs_detection_started;
DROP INDEX alert_evidence_alert_event_idx;
DROP INDEX alerts_previous_alert_idx;
DROP INDEX alerts_summary_prefix_idx;
DROP INDEX alerts_created_idx;
DROP INDEX alerts_last_event_idx;
ALTER TABLE detection_runs DROP COLUMN trigger;
ALTER TABLE pipeline_runs DROP COLUMN trigger;

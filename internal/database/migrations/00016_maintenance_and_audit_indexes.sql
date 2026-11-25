-- +goose Up
-- Daily detection_runs maintenance checks alert_occurrences for rows of the
-- runs it deletes, so that foreign-key lookup needs its own index.
CREATE INDEX alert_occurrences_detection_run_idx ON alert_occurrences (detection_run_id);

-- 00009's partial indexes only cover rows that carry a request or trace id;
-- the empty string made every background event occupy them.
UPDATE audit_events SET request_id = NULL WHERE request_id = '';
UPDATE audit_events SET trace_id = NULL WHERE trace_id = '';

-- +goose Down
DROP INDEX IF EXISTS alert_occurrences_detection_run_idx;

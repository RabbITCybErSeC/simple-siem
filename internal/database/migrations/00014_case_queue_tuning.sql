-- +goose Up
CREATE INDEX cases_open_created_idx ON cases (created_at, id)
    WHERE status IN ('OPEN', 'IN_PROGRESS');
CREATE INDEX cases_open_last_event_idx ON cases (last_event_at DESC, id DESC)
    WHERE status IN ('OPEN', 'IN_PROGRESS');
CREATE INDEX cases_closed_at_idx ON cases (closed_at DESC, id DESC)
    WHERE status = 'CLOSED';
DROP INDEX cases_queue_created_idx;
DROP INDEX cases_queue_last_event_idx;

-- +goose Down
CREATE INDEX cases_queue_last_event_idx ON cases (status, last_event_at DESC, id DESC);
CREATE INDEX cases_queue_created_idx ON cases (status, created_at, id);
DROP INDEX cases_closed_at_idx;
DROP INDEX cases_open_last_event_idx;
DROP INDEX cases_open_created_idx;

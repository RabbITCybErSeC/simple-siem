-- +goose Up
-- Plain CREATE INDEX stays allowed for cases at this volume; see the index-build rule in docs/data-model.md.
CREATE INDEX cases_last_event_idx ON cases (last_event_at DESC, id DESC);
CREATE INDEX cases_created_idx ON cases (created_at, id);

-- +goose Down
DROP INDEX cases_created_idx;
DROP INDEX cases_last_event_idx;

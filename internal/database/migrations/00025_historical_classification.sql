-- +goose Up
-- A historical snapshot is an unresolved alert that existed before access
-- scoping (migration 00021) was introduced. New alerts, including those from
-- legacy manifests with no tags, must never become auto-classifiable.
ALTER TABLE alerts
    ADD COLUMN access_legacy_snapshot boolean NOT NULL DEFAULT false;

UPDATE alerts
SET access_legacy_snapshot = true
WHERE access_classification = 'UNCLASSIFIED'
  AND access_tags = '[]'::jsonb
  AND detection_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'
  AND detection_version ~ '^\d+\.\d+\.\d+$'
  AND created_at < (
      SELECT min(tstamp)
      FROM goose_db_version
      WHERE version_id = 21 AND is_applied
  );

-- Each explicit reviewed classification application is an immutable audit
-- ledger entry bound to the exact preview request. Targets name each alert and
-- its exact old and new snapshot, so ordinary updates can never reuse them.
CREATE TABLE access_historical_mapping_applications (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    request_fingerprint text NOT NULL UNIQUE
        CHECK (request_fingerprint ~ '^[0-9a-f]{64}$'),
    resulting_fingerprint text
        CHECK (resulting_fingerprint IS NULL OR resulting_fingerprint ~ '^[0-9a-f]{64}$'),
    rules jsonb NOT NULL CHECK (jsonb_typeof(rules) = 'array'),
    actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
    preview_revision bigint NOT NULL CHECK (preview_revision >= 1),
    classified_alerts int NOT NULL CHECK (classified_alerts > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE access_historical_mapping_targets (
    application_id uuid NOT NULL
        REFERENCES access_historical_mapping_applications(id) ON DELETE CASCADE,
    alert_id uuid NOT NULL REFERENCES alerts(id),
    previous_classification text NOT NULL CHECK (previous_classification = 'UNCLASSIFIED'),
    previous_tags jsonb NOT NULL CHECK (previous_tags = '[]'::jsonb),
    new_classification text NOT NULL CHECK (new_classification = 'CLASSIFIED'),
    new_tags jsonb NOT NULL CHECK (access_tags_are_canonical(new_tags)),
    PRIMARY KEY (application_id, alert_id)
);
CREATE INDEX access_historical_mapping_targets_alert_idx
    ON access_historical_mapping_targets (alert_id);

-- Ordinary updates, including direct SQL, still cannot clear an unresolved
-- snapshot. The only exception is one exact classified transition for a marked
-- historical alert with no tags, bound to a matching ledger target row.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enforce_alert_access_snapshot() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.access_legacy_snapshot IS DISTINCT FROM OLD.access_legacy_snapshot THEN
        RAISE EXCEPTION 'historical alert eligibility marker cannot change'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.access_tags IS DISTINCT FROM OLD.access_tags
       AND NOT (NEW.access_tags @> OLD.access_tags) THEN
        RAISE EXCEPTION 'alert access tags may only be added'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.access_classification IS DISTINCT FROM OLD.access_classification THEN
        IF OLD.access_classification = 'CLASSIFIED' THEN
            -- Tightening a classified alert remains allowed.
            RETURN NEW;
        END IF;
        IF OLD.access_classification = 'UNCLASSIFIED'
           AND NEW.access_classification = 'CLASSIFIED'
           AND OLD.access_legacy_snapshot
           AND OLD.detection_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'
           AND OLD.detection_version ~ '^\d+\.\d+\.\d+$'
           AND OLD.access_tags = '[]'::jsonb
           AND access_tags_are_canonical(NEW.access_tags)
           AND EXISTS (
               SELECT 1 FROM access_policy WHERE id AND state = 'PREVIEW'
           )
           AND EXISTS (
               SELECT 1
               FROM access_historical_mapping_targets AS target
               JOIN access_historical_mapping_applications AS application
                 ON application.id = target.application_id
               WHERE target.alert_id = OLD.id
                 AND target.previous_classification = OLD.access_classification
                 AND target.previous_tags = OLD.access_tags
                 AND target.new_classification = NEW.access_classification
                 AND target.new_tags = NEW.access_tags
           ) THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'unresolved alert access classification cannot change'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

DROP TRIGGER alerts_access_snapshot_guard ON alerts;
CREATE TRIGGER alerts_access_snapshot_guard
BEFORE UPDATE OF access_classification, access_tags, access_legacy_snapshot ON alerts
FOR EACH ROW EXECUTE FUNCTION enforce_alert_access_snapshot();

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_policy WHERE state = 'ACTIVE') THEN
        RAISE EXCEPTION 'refusing to remove historical classification support after activation';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP TRIGGER alerts_access_snapshot_guard ON alerts;
DROP FUNCTION enforce_alert_access_snapshot();
DROP TABLE access_historical_mapping_targets;
DROP TABLE access_historical_mapping_applications;
ALTER TABLE alerts DROP COLUMN access_legacy_snapshot;

-- +goose StatementBegin
CREATE FUNCTION enforce_alert_access_snapshot() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.access_tags IS DISTINCT FROM OLD.access_tags
       AND NOT (NEW.access_tags @> OLD.access_tags) THEN
        RAISE EXCEPTION 'alert access tags may only be added'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.access_classification IS DISTINCT FROM OLD.access_classification
       AND OLD.access_classification <> 'CLASSIFIED' THEN
        RAISE EXCEPTION 'unresolved alert access classification cannot change'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER alerts_access_snapshot_guard
BEFORE UPDATE OF access_classification, access_tags ON alerts
FOR EACH ROW EXECUTE FUNCTION enforce_alert_access_snapshot();

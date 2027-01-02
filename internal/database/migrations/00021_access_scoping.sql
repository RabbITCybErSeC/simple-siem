-- +goose Up
-- Canonical access tags are lower-case identifiers shared by manifests, stored
-- snapshots, grants, and the database evaluator. Ordering uses the C collation
-- so it matches Go byte order regardless of the database locale.
-- +goose StatementBegin
CREATE FUNCTION access_tags_are_canonical(tags jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN tags IS NULL OR jsonb_typeof(tags) <> 'array' THEN false
        WHEN jsonb_array_length(tags) = 0 THEN false
        WHEN EXISTS (
            SELECT 1
            FROM jsonb_array_elements(tags) AS elements(element)
            WHERE jsonb_typeof(element) <> 'string'
               OR (element #>> '{}') !~ '^[a-z][a-z0-9_-]{0,63}$'
        ) THEN false
        ELSE tags = (
            SELECT COALESCE(jsonb_agg(tag ORDER BY tag COLLATE "C"), '[]'::jsonb)
            FROM (
                SELECT DISTINCT tag
                FROM jsonb_array_elements_text(tags) AS elements(tag)
            ) AS unique_tags
        )
    END
$$;
-- +goose StatementEnd

-- The staged policy singleton. Activation is deliberately absent from this
-- slice; everything starts in PREVIEW with revision 1.
CREATE TABLE access_policy (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    state text NOT NULL DEFAULT 'PREVIEW' CHECK (state IN ('PREVIEW', 'ACTIVE')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL
);
INSERT INTO access_policy (id) VALUES (true);

CREATE TABLE access_grants (
    role_name text NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
    access_tag text NOT NULL CHECK (access_tag ~ '^[a-z][a-z0-9_-]{0,63}$'),
    permission text NOT NULL REFERENCES permissions(name)
        CHECK (permission IN ('case:read', 'case:write', 'case:close', 'case:merge', 'alert:read')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (role_name, access_tag, permission)
);
CREATE INDEX access_grants_role_tag_idx ON access_grants (role_name, access_tag);

-- Built-in roles keep their seeded global permissions as ceilings for every
-- scoped grant. Custom roles carry their own explicit subset in access_grants.
-- +goose StatementBegin
CREATE FUNCTION access_grant_respects_builtin_ceiling() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.role_name IN ('ADMIN', 'SECURITY_ENGINEER', 'ANALYST', 'READ_ONLY', 'SERVICE')
       AND NOT EXISTS (
           SELECT 1
           FROM role_permissions
           WHERE role_permissions.role_name = NEW.role_name
             AND role_permissions.permission = NEW.permission
       ) THEN
        RAISE EXCEPTION 'access grant % on tag % for built-in role % exceeds its global permissions',
            NEW.permission, NEW.access_tag, NEW.role_name
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER access_grants_builtin_ceiling
BEFORE INSERT OR UPDATE ON access_grants
FOR EACH ROW EXECUTE FUNCTION access_grant_respects_builtin_ceiling();

-- Any direct or service grant write advances the policy revision, so a stale
-- preview or activation can never bind to a changed policy.
-- +goose StatementBegin
CREATE FUNCTION bump_access_policy_revision() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE access_policy
    SET revision = revision + 1, updated_at = now()
    WHERE id;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER access_grants_revision_guard
AFTER INSERT OR UPDATE OR DELETE ON access_grants
FOR EACH STATEMENT EXECUTE FUNCTION bump_access_policy_revision();

ALTER TABLE alerts
    ADD COLUMN access_classification text NOT NULL DEFAULT 'UNCLASSIFIED',
    ADD COLUMN access_tags jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD CONSTRAINT alerts_access_classification_check
        CHECK (access_classification IN ('CLASSIFIED', 'UNCLASSIFIED', 'INVALID')),
    ADD CONSTRAINT alerts_access_tags_array_check
        CHECK (jsonb_typeof(access_tags) = 'array'),
    ADD CONSTRAINT alerts_access_snapshot_check
        CHECK (access_classification <> 'CLASSIFIED' OR access_tags_are_canonical(access_tags));

-- Snapshots only tighten: tags may be added, classifications may move toward a
-- more restrictive value, and an unresolved classification never clears.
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

-- Case requirements are derived from every linked alert; one unresolved alert
-- restricts the whole case and an alert-less case never allows by empty set.
CREATE VIEW case_access_requirements AS
SELECT
    cases.id AS case_id,
    CASE
        WHEN NOT EXISTS (
            SELECT 1 FROM case_alerts WHERE case_alerts.case_id = cases.id
        ) THEN 'UNCLASSIFIED'
        WHEN EXISTS (
            SELECT 1
            FROM case_alerts
            JOIN alerts ON alerts.id = case_alerts.alert_id
            WHERE case_alerts.case_id = cases.id
              AND alerts.access_classification = 'INVALID'
        ) THEN 'INVALID'
        WHEN EXISTS (
            SELECT 1
            FROM case_alerts
            JOIN alerts ON alerts.id = case_alerts.alert_id
            WHERE case_alerts.case_id = cases.id
              AND alerts.access_classification <> 'CLASSIFIED'
        ) THEN 'UNCLASSIFIED'
        ELSE 'CLASSIFIED'
    END AS access_classification,
    COALESCE((
        SELECT jsonb_agg(tag ORDER BY tag COLLATE "C")
        FROM (
            SELECT DISTINCT tag
            FROM case_alerts
            JOIN alerts ON alerts.id = case_alerts.alert_id
            CROSS JOIN LATERAL jsonb_array_elements_text(alerts.access_tags) AS elements(tag)
            WHERE case_alerts.case_id = cases.id
        ) AS unique_tags
    ), '[]'::jsonb) AS access_tags
FROM cases;

-- Linked alerts inherit the full containing-case requirement; unlinked alerts
-- keep their own snapshot. Alert-read coverage is still required by the
-- evaluator for the alert:read action.
CREATE VIEW alert_access_requirements AS
SELECT
    alerts.id AS alert_id,
    COALESCE(case_access_requirements.access_classification, alerts.access_classification) AS access_classification,
    COALESCE(case_access_requirements.access_tags, alerts.access_tags) AS access_tags
FROM alerts
LEFT JOIN case_alerts ON case_alerts.alert_id = alerts.id
LEFT JOIN case_access_requirements ON case_access_requirements.case_id = case_alerts.case_id;

-- The single database predicate future reads and writes share. Every required
-- tag needs the requested action; mutations additionally need case:read.
-- +goose StatementBegin
CREATE FUNCTION access_allows(
    actor_user_id uuid,
    required_tags jsonb,
    classification text,
    requested_action text
) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    WITH qualified_grants AS (
        SELECT access_grants.access_tag, access_grants.permission
        FROM access_grants
        JOIN user_roles ON user_roles.role_name = access_grants.role_name
        JOIN users ON users.id = user_roles.user_id
        WHERE users.id = actor_user_id
          AND users.status = 'ACTIVE'
          AND (
              access_grants.role_name NOT IN ('ADMIN', 'SECURITY_ENGINEER', 'ANALYST', 'READ_ONLY', 'SERVICE')
              OR EXISTS (
                  SELECT 1
                  FROM role_permissions
                  WHERE role_permissions.role_name = access_grants.role_name
                    AND role_permissions.permission = access_grants.permission
              )
          )
    )
    SELECT CASE
        WHEN classification IS NOT DISTINCT FROM 'CLASSIFIED'
         AND access_tags_are_canonical(required_tags)
         AND requested_action IS NOT NULL
         AND requested_action IN ('case:read', 'alert:read', 'case:write', 'case:close', 'case:merge')
         AND EXISTS (
             SELECT 1 FROM users
             WHERE users.id = actor_user_id AND users.status = 'ACTIVE'
         )
        THEN NOT EXISTS (
            SELECT 1
            FROM jsonb_array_elements_text(required_tags) AS required(tag)
            WHERE NOT EXISTS (
                SELECT 1 FROM qualified_grants
                WHERE qualified_grants.access_tag = required.tag
                  AND qualified_grants.permission = requested_action
            )
            OR (
                requested_action IN ('case:write', 'case:close', 'case:merge')
                AND NOT EXISTS (
                    SELECT 1 FROM qualified_grants
                    WHERE qualified_grants.access_tag = required.tag
                      AND qualified_grants.permission = 'case:read'
                )
            )
        )
        ELSE false
    END
$$;
-- +goose StatementEnd

-- +goose Down
-- Once activated, this boundary must not silently restore global reads.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_policy WHERE state = 'ACTIVE') THEN
        RAISE EXCEPTION 'refusing to remove access scoping after activation';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP VIEW alert_access_requirements;
DROP VIEW case_access_requirements;
DROP FUNCTION access_allows(uuid, jsonb, text, text);
ALTER TABLE alerts DROP CONSTRAINT alerts_access_snapshot_check;
ALTER TABLE alerts DROP CONSTRAINT alerts_access_tags_array_check;
ALTER TABLE alerts DROP CONSTRAINT alerts_access_classification_check;
DROP TRIGGER alerts_access_snapshot_guard ON alerts;
DROP FUNCTION enforce_alert_access_snapshot();
ALTER TABLE alerts DROP COLUMN access_tags, DROP COLUMN access_classification;
DROP TABLE access_grants;
DROP FUNCTION bump_access_policy_revision();
DROP FUNCTION access_grant_respects_builtin_ceiling();
DROP TABLE access_policy;
DROP FUNCTION access_tags_are_canonical(jsonb);

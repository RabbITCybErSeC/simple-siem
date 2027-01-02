-- +goose Up
-- Effective allowed tags for one actor and one scoped action. This is the
-- set-based form of access_allows: each required tag needs a qualified grant
-- for the action, and mutations also need a qualified case:read grant.
-- +goose StatementBegin
CREATE FUNCTION access_allowed_tags(actor_user_id uuid, requested_action text) RETURNS jsonb
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    WITH qualified AS (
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
        WHEN requested_action IS NULL
          OR requested_action NOT IN ('case:read', 'alert:read', 'case:write', 'case:close', 'case:merge')
          OR NOT EXISTS (
              SELECT 1 FROM users
              WHERE users.id = actor_user_id AND users.status = 'ACTIVE'
          )
        THEN '[]'::jsonb
        ELSE COALESCE((
            SELECT jsonb_agg(access_tag ORDER BY access_tag COLLATE "C")
            FROM (
                SELECT DISTINCT qualified.access_tag
                FROM qualified
                WHERE qualified.permission = requested_action
                  AND (
                      requested_action NOT IN ('case:write', 'case:close', 'case:merge')
                      OR EXISTS (
                          SELECT 1
                          FROM qualified AS read_grant
                          WHERE read_grant.access_tag = qualified.access_tag
                            AND read_grant.permission = 'case:read'
                      )
                  )
            ) AS eligible
        ), '[]'::jsonb)
    END
$$;
-- +goose StatementEnd

-- Rewrite access_allows to evaluate the exact same allowed-tag set, so the
-- single-resource predicate and the set-based query filters cannot drift.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION access_allows(
    actor_user_id uuid,
    required_tags jsonb,
    classification text,
    requested_action text
) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN classification IS NOT DISTINCT FROM 'CLASSIFIED'
         AND access_tags_are_canonical(required_tags)
         AND requested_action IS NOT NULL
         AND requested_action IN ('case:read', 'alert:read', 'case:write', 'case:close', 'case:merge')
         AND EXISTS (
             SELECT 1 FROM users
             WHERE users.id = actor_user_id AND users.status = 'ACTIVE'
         )
        THEN required_tags <@ access_allowed_tags(actor_user_id, requested_action)
        ELSE false
    END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_policy WHERE state = 'ACTIVE') THEN
        RAISE EXCEPTION 'refusing to remove access scoping after activation';
    END IF;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION access_allows(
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

DROP FUNCTION access_allowed_tags(uuid, text);

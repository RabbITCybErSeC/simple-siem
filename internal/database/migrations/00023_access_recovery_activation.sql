-- +goose Up
-- GLOBAL_AUDITOR reads all audit events without gaining case, evidence,
-- account, or policy access. Its only permission is audit:read.
INSERT INTO roles (name, description)
VALUES ('GLOBAL_AUDITOR', 'Read all audit events without case, account, or policy access')
ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description;
INSERT INTO role_permissions (role_name, permission)
VALUES ('GLOBAL_AUDITOR', 'audit:read')
ON CONFLICT DO NOTHING;

-- Add GLOBAL_AUDITOR to the built-in ceiling list so it can never receive
-- scoped grants, and so direct grant rows cannot bypass the ceiling.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION access_grant_respects_builtin_ceiling() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.role_name IN ('ADMIN', 'SECURITY_ENGINEER', 'ANALYST', 'READ_ONLY', 'SERVICE', 'GLOBAL_AUDITOR')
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION access_allowed_tags(actor_user_id uuid, requested_action text) RETURNS jsonb
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    WITH qualified AS (
        SELECT access_grants.access_tag, access_grants.permission
        FROM access_grants
        JOIN user_roles ON user_roles.role_name = access_grants.role_name
        JOIN users ON users.id = user_roles.user_id
        WHERE users.id = actor_user_id
          AND users.status = 'ACTIVE'
          AND (
              access_grants.role_name NOT IN ('ADMIN', 'SECURITY_ENGINEER', 'ANALYST', 'READ_ONLY', 'SERVICE', 'GLOBAL_AUDITOR')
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

-- Activation is irreversible once it commits: no deactivation, metadata
-- rewrite, or policy-row deletion is accepted later. The audit event and this
-- metadata make the boundary explicit for rollback and older binaries.
ALTER TABLE access_policy
    ADD COLUMN activated_at timestamptz,
    ADD COLUMN activated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN activation_fingerprint text;

-- +goose StatementBegin
CREATE FUNCTION enforce_access_policy_activation_irreversible() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.state = 'ACTIVE' THEN
            RAISE EXCEPTION 'access policy activation is irreversible; refusing to delete an active policy'
                USING ERRCODE = '23514';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.state = 'ACTIVE' AND (
        NEW.state IS DISTINCT FROM 'ACTIVE'
        OR NEW.activated_at IS DISTINCT FROM OLD.activated_at
        OR NEW.activated_by IS DISTINCT FROM OLD.activated_by
        OR NEW.activation_fingerprint IS DISTINCT FROM OLD.activation_fingerprint
    ) THEN
        RAISE EXCEPTION 'access policy activation is irreversible; refusing to deactivate or rewrite an active policy'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER access_policy_activation_guard
BEFORE UPDATE OR DELETE ON access_policy
FOR EACH ROW EXECUTE FUNCTION enforce_access_policy_activation_irreversible();

-- +goose StatementBegin
CREATE FUNCTION forbid_access_policy_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_policy WHERE state = 'ACTIVE') THEN
        RAISE EXCEPTION 'access policy activation is irreversible; refusing to truncate an active policy'
            USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER access_policy_truncate_guard
BEFORE TRUNCATE ON access_policy
FOR EACH STATEMENT EXECUTE FUNCTION forbid_access_policy_truncate();

-- +goose Down
-- Once activated, no down migration may restore global reads or reopen older
-- binaries. Refuse before changing any schema or role rows.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM access_policy WHERE state = 'ACTIVE') THEN
        RAISE EXCEPTION 'refusing to remove access policy activation after activation';
    END IF;
END;
$$;
-- +goose StatementEnd

DROP TRIGGER access_policy_truncate_guard ON access_policy;
DROP FUNCTION forbid_access_policy_truncate();
DROP TRIGGER access_policy_activation_guard ON access_policy;
DROP FUNCTION enforce_access_policy_activation_irreversible();
ALTER TABLE access_policy
    DROP COLUMN activation_fingerprint,
    DROP COLUMN activated_by,
    DROP COLUMN activated_at;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION access_allowed_tags(actor_user_id uuid, requested_action text) RETURNS jsonb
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION access_grant_respects_builtin_ceiling() RETURNS trigger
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

DELETE FROM access_grants WHERE role_name = 'GLOBAL_AUDITOR';
DELETE FROM role_permissions WHERE role_name = 'GLOBAL_AUDITOR';
DELETE FROM user_roles WHERE role_name = 'GLOBAL_AUDITOR';
DELETE FROM roles WHERE name = 'GLOBAL_AUDITOR';

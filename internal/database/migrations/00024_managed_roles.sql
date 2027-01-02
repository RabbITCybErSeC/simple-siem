-- +goose Up
-- Roles created or edited through the versioned policy are managed there:
-- their global permissions are derived from their scoped grants and removing
-- them from the policy removes the role. Roles provisioned outside the policy
-- keep their permissions and grants untouched.
ALTER TABLE roles ADD COLUMN policy_managed boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE roles DROP COLUMN policy_managed;

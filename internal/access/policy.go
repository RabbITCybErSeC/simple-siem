package access

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/goccy/go-yaml"
	"gorm.io/gorm"
)

const customRoleDescription = "Custom access role"

var roleNamePattern = regexp.MustCompile(`^[A-Z][A-Z_]{0,63}$`)

type policyYAML struct {
	Version *int        `yaml:"version"`
	Roles   *[]roleYAML `yaml:"roles"`
}

type roleYAML struct {
	Name   *string          `yaml:"name"`
	Grants *[]tagGrantsYAML `yaml:"grants"`
}

type tagGrantsYAML struct {
	AccessTag   *string   `yaml:"accessTag"`
	Permissions *[]string `yaml:"permissions"`
}

type roleNameRow struct {
	Name          string `gorm:"column:name"`
	PolicyManaged bool   `gorm:"column:policy_managed"`
}

type policyUserRow struct {
	ID          string `gorm:"column:id"`
	DisplayName string `gorm:"column:display_name"`
}

type effectiveGrantKey struct {
	AccessTag  string
	Permission Action
}

type userRoleRow struct {
	UserID   string `gorm:"column:user_id"`
	RoleName string `gorm:"column:role_name"`
}

type policyPreviewFingerprintInput struct {
	State            string
	Revision         int64
	Current          Policy
	Proposed         Policy
	Diff             PolicyDiff
	AffectedAccounts []PolicyAccountImpact
}

// BuiltinRole reports whether name is one of the seeded roles whose global
// permissions are fixed ceilings for scoped grants.
func BuiltinRole(name string) bool {
	return builtinRoles[name]
}

// NormalizePolicy validates a policy document and returns its canonical form.
func NormalizePolicy(policy Policy) (Policy, error) {
	normalized, err := normalizePolicy(policy)
	if err != nil {
		return Policy{}, err
	}
	if _, err := marshalPolicyYAML(normalized); err != nil {
		return Policy{}, err
	}
	return normalized, nil
}

func normalizePolicy(policy Policy) (Policy, error) {
	if policy.Version == 0 {
		return Policy{}, fmt.Errorf("%w: version is required", ErrInvalidPolicy)
	}
	if policy.Version != PolicyVersion {
		return Policy{}, fmt.Errorf("%w: %d", ErrUnsupportedPolicyVersion, policy.Version)
	}
	if policy.Roles == nil {
		return Policy{}, fmt.Errorf("%w: roles is required", ErrInvalidPolicy)
	}
	if len(policy.Roles) > MaxPolicyRoles {
		return Policy{}, fmt.Errorf("%w: at most %d roles are allowed", ErrInvalidPolicy, MaxPolicyRoles)
	}

	roleNames := make(map[string]bool, len(policy.Roles))
	flatGrants := make([]Grant, 0)
	for _, role := range policy.Roles {
		if !roleNamePattern.MatchString(role.Name) || len(role.Name) > MaxRoleNameLength {
			return Policy{}, fmt.Errorf("%w: invalid role name %q", ErrInvalidPolicy, role.Name)
		}
		if roleNames[role.Name] {
			return Policy{}, fmt.Errorf("%w: duplicate role %q", ErrInvalidPolicy, role.Name)
		}
		roleNames[role.Name] = true
		for _, tag := range role.Grants {
			if !ValidTag(tag.AccessTag) {
				return Policy{}, fmt.Errorf("%w: %q", ErrInvalidTag, tag.AccessTag)
			}
			if len(tag.Permissions) == 0 {
				return Policy{}, fmt.Errorf("%w: role %s tag %s needs at least one permission",
					ErrInvalidPolicy, role.Name, tag.AccessTag)
			}
			for _, permission := range tag.Permissions {
				if !scopedActions[permission] {
					return Policy{}, fmt.Errorf("%w: %q", ErrInvalidAction, permission)
				}
				flatGrants = append(flatGrants, Grant{
					Role: role.Name, AccessTag: tag.AccessTag, Permission: permission,
				})
			}
		}
	}
	if len(flatGrants) > MaxPolicyGrants {
		return Policy{}, fmt.Errorf("%w: at most %d grants are allowed", ErrInvalidPolicy, MaxPolicyGrants)
	}
	normalizedGrants, err := normalizeGrants(flatGrants)
	if err != nil {
		return Policy{}, err
	}

	grantsByRole := make(map[string][]Grant, len(roleNames))
	for _, grant := range normalizedGrants {
		grantsByRole[grant.Role] = append(grantsByRole[grant.Role], grant)
	}
	roles := make([]RolePolicy, 0, len(policy.Roles))
	for _, role := range policy.Roles {
		grouped := groupGrantsByTag(grantsByRole[role.Name])
		roles = append(roles, RolePolicy{Name: role.Name, Grants: grouped})
	}
	slices.SortFunc(roles, func(left, right RolePolicy) int {
		return strings.Compare(left.Name, right.Name)
	})
	return Policy{Version: PolicyVersion, Roles: roles}, nil
}

// ParsePolicyYAML strictly parses and validates a bounded versioned policy
// document. Unknown fields, trailing documents, malformed values, unknown
// permissions, and duplicate grants are rejected.
func ParsePolicyYAML(data []byte) (Policy, error) {
	if len(data) > MaxPolicyYAMLBytes {
		return Policy{}, fmt.Errorf("%w: document exceeds %d bytes", ErrPolicyTooLarge, MaxPolicyYAMLBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return Policy{}, fmt.Errorf("%w: document is empty", ErrInvalidPolicyYAML)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data), yaml.Strict())
	var document policyYAML
	if err := decoder.Decode(&document); err != nil {
		return Policy{}, fmt.Errorf("%w: malformed or unsupported document", ErrInvalidPolicyYAML)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Policy{}, fmt.Errorf("%w: multiple YAML documents are not allowed", ErrInvalidPolicyYAML)
	}
	if document.Version == nil {
		return Policy{}, fmt.Errorf("%w: version is required", ErrInvalidPolicy)
	}
	if *document.Version != PolicyVersion {
		return Policy{}, fmt.Errorf("%w: %d", ErrUnsupportedPolicyVersion, *document.Version)
	}
	if document.Roles == nil {
		return Policy{}, fmt.Errorf("%w: roles is required", ErrInvalidPolicy)
	}

	roles := make([]RolePolicy, 0, len(*document.Roles))
	for _, role := range *document.Roles {
		if role.Name == nil || *role.Name == "" {
			return Policy{}, fmt.Errorf("%w: role name is required", ErrInvalidPolicy)
		}
		grants := make([]TagGrants, 0)
		if role.Grants != nil {
			for _, tag := range *role.Grants {
				if tag.AccessTag == nil || *tag.AccessTag == "" {
					return Policy{}, fmt.Errorf("%w: access tag is required", ErrInvalidTag)
				}
				permissions := make([]Action, 0)
				if tag.Permissions != nil {
					for _, permission := range *tag.Permissions {
						permissions = append(permissions, Action(permission))
					}
				}
				grants = append(grants, TagGrants{
					AccessTag: *tag.AccessTag, Permissions: permissions,
				})
			}
		}
		roles = append(roles, RolePolicy{Name: *role.Name, Grants: grants})
	}
	return NormalizePolicy(Policy{Version: *document.Version, Roles: roles})
}

// FormatPolicyYAML validates and serializes a policy as bounded canonical YAML.
// It contains only role names, access tags, and scoped permissions.
func FormatPolicyYAML(policy Policy) ([]byte, error) {
	normalized, err := normalizePolicy(policy)
	if err != nil {
		return nil, err
	}
	return marshalPolicyYAML(normalized)
}

func marshalPolicyYAML(policy Policy) ([]byte, error) {
	encoded, err := yaml.MarshalWithOptions(policy, yaml.Indent(2))
	if err != nil {
		return nil, fmt.Errorf("encode access policy YAML: %w", err)
	}
	if len(encoded) > MaxPolicyYAMLBytes {
		return nil, fmt.Errorf("%w: document exceeds %d bytes", ErrPolicyTooLarge, MaxPolicyYAMLBytes)
	}
	return encoded, nil
}

// LoadPolicy reads the current roles and scoped grants as a canonical policy.
func LoadPolicy(ctx context.Context, database *gorm.DB) (Policy, error) {
	return loadPolicy(database.WithContext(ctx))
}

// ExportPolicyYAML returns the current policy and its bounded YAML export.
func ExportPolicyYAML(ctx context.Context, database *gorm.DB) (Policy, string, error) {
	var policy Policy
	var encoded []byte
	err := database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		loaded, err := loadPolicy(tx)
		if err != nil {
			return err
		}
		formatted, err := FormatPolicyYAML(loaded)
		if err != nil {
			return err
		}
		policy = loaded
		encoded = formatted
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Policy{}, "", err
	}
	return policy, string(encoded), nil
}

// LoadPolicySnapshot reads the current policy, its bounded YAML export, and the
// activation preview inside one consistent database snapshot.
func LoadPolicySnapshot(ctx context.Context, database *gorm.DB) (PolicySnapshot, error) {
	var snapshot PolicySnapshot
	err := database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		state, policy, err := loadPolicyState(tx)
		if err != nil {
			return err
		}
		formatted, err := FormatPolicyYAML(policy)
		if err != nil {
			return err
		}
		preview, err := loadPreview(tx)
		if err != nil {
			return err
		}
		snapshot = PolicySnapshot{
			State:   state,
			Policy:  policy,
			YAML:    string(formatted),
			Preview: preview,
		}
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return PolicySnapshot{}, err
	}
	return snapshot, nil
}

// PreviewPolicyChange validates a proposed policy, reports grant and role
// differences and affected accounts, and binds the result to the current
// revision without writing anything.
func PreviewPolicyChange(
	ctx context.Context, database *gorm.DB, expectedRevision int64, policy Policy,
) (PolicyPreview, error) {
	normalized, err := NormalizePolicy(policy)
	if err != nil {
		return PolicyPreview{}, err
	}
	var preview PolicyPreview
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		state, current, err := loadPolicyState(tx)
		if err != nil {
			return err
		}
		if err := validatePolicyTargets(tx, current, normalized); err != nil {
			return err
		}
		diff := diffPolicies(current, normalized)
		accounts, err := loadPolicyAccountImpacts(tx, current, normalized)
		if err != nil {
			return err
		}
		preview = PolicyPreview{
			State:            state,
			Current:          current,
			Proposed:         normalized,
			Stale:            state.Revision != expectedRevision,
			Diff:             diff,
			AffectedAccounts: accounts,
			Fingerprint:      fingerprintPolicyPreview(state, current, normalized, diff, accounts),
		}
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return PolicyPreview{}, err
	}
	return preview, nil
}

// ApplyPolicy atomically validates and stores a proposed policy at the
// expected revision and preview fingerprint, reconciles custom roles, derives
// custom-role global permissions from their scoped grants, advances the
// revision, and writes one durable audit event. Any failure rolls back all
// changes.
func ApplyPolicy(
	ctx context.Context, database *gorm.DB, actor PolicyActor,
	expectedRevision int64, previewFingerprint string, policy Policy,
) (PolicyState, error) {
	normalized, err := NormalizePolicy(policy)
	if err != nil {
		return PolicyState{}, err
	}
	actor.UserID = strings.ToLower(actor.UserID)
	if !audit.ValidID(actor.UserID) {
		return PolicyState{}, ErrForbidden
	}
	if previewFingerprint == "" {
		return PolicyState{}, ErrPreviewStale
	}

	var updated PolicyState
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		isAdmin, err := isActiveAdmin(tx, actor.UserID)
		if err != nil {
			return fmt.Errorf("check policy actor: %w", err)
		}
		if !isAdmin {
			return ErrForbidden
		}
		currentState, err := lockPolicyRow(tx)
		if err != nil {
			return err
		}
		if currentState.Revision != expectedRevision {
			return fmt.Errorf("%w: policy is at revision %d, expected %d",
				ErrRevisionConflict, currentState.Revision, expectedRevision)
		}
		// Lock read tables shared and mutated role tables for write so the
		// transaction never upgrades a table lock.
		for _, statement := range []string{
			"LOCK TABLE users IN SHARE MODE",
			"LOCK TABLE user_roles IN SHARE MODE",
			"LOCK TABLE roles IN SHARE ROW EXCLUSIVE MODE",
			"LOCK TABLE role_permissions IN SHARE ROW EXCLUSIVE MODE",
		} {
			if err := tx.Exec(statement).Error; err != nil {
				return fmt.Errorf("lock policy snapshot: %w", err)
			}
		}
		isAdmin, err = isActiveAdmin(tx, actor.UserID)
		if err != nil {
			return fmt.Errorf("recheck policy actor: %w", err)
		}
		if !isAdmin {
			return ErrForbidden
		}

		current, err := loadPolicy(tx)
		if err != nil {
			return err
		}
		if err := validatePolicyTargets(tx, current, normalized); err != nil {
			return err
		}
		diff := diffPolicies(current, normalized)
		if diff.IsEmpty() {
			return ErrPolicyUnchanged
		}
		accounts, err := loadPolicyAccountImpacts(tx, current, normalized)
		if err != nil {
			return err
		}
		fingerprint := fingerprintPolicyPreview(currentState, current, normalized, diff, accounts)
		if fingerprint != previewFingerprint {
			return ErrPreviewStale
		}

		if err := reconcileRoles(tx, current, normalized, diff); err != nil {
			return err
		}
		if err := replacePolicyGrants(tx, flattenPolicyGrants(normalized)); err != nil {
			return err
		}
		if err := tx.Exec(
			"UPDATE access_policy SET revision = ?, updated_at = now(), updated_by = ? WHERE id",
			currentState.Revision+1, actor.UserID,
		).Error; err != nil {
			return fmt.Errorf("record access policy revision: %w", err)
		}
		next, err := readPolicy(tx)
		if err != nil {
			return err
		}
		updated = next

		event := policyAuditEvent(actor, "apply_policy")
		event.Changes = map[string]any{
			"revision":         updated.Revision,
			"previousRevision": currentState.Revision,
			"roleCount":        len(normalized.Roles),
			"grantCount":       len(flattenPolicyGrants(normalized)),
			"addedRoles":       diff.AddedRoles,
			"removedRoles":     diff.RemovedRoles,
			"addedGrants":      auditGrants(diff.AddedGrants),
			"removedGrants":    auditGrants(diff.RemovedGrants),
		}
		if err := audit.Record(tx, event); err != nil {
			return fmt.Errorf("%w: %v", ErrPolicyAuditUnavailable, err)
		}
		return nil
	})
	if err != nil {
		return PolicyState{}, err
	}
	return updated, nil
}

func loadPolicy(database *gorm.DB) (Policy, error) {
	grants, err := listGrants(database)
	if err != nil {
		return Policy{}, err
	}
	var roleRows []roleNameRow
	if err := database.Raw(
		"SELECT name, policy_managed FROM roles ORDER BY name",
	).Scan(&roleRows).Error; err != nil {
		return Policy{}, fmt.Errorf("list roles: %w", err)
	}
	grantsByRole := make(map[string][]Grant, len(grants))
	for _, grant := range grants {
		grantsByRole[grant.Role] = append(grantsByRole[grant.Role], grant)
	}
	names := make(map[string]bool, len(roleRows))
	for _, row := range roleRows {
		if builtinRoles[row.Name] {
			if len(grantsByRole[row.Name]) > 0 {
				names[row.Name] = true
			}
			continue
		}
		if row.PolicyManaged {
			names[row.Name] = true
		}
	}
	roleNames := make([]string, 0, len(names))
	for name := range names {
		roleNames = append(roleNames, name)
	}
	slices.Sort(roleNames)
	roles := make([]RolePolicy, 0, len(roleNames))
	for _, name := range roleNames {
		roles = append(roles, RolePolicy{Name: name, Grants: groupGrantsByTag(grantsByRole[name])})
	}
	return NormalizePolicy(Policy{Version: PolicyVersion, Roles: roles})
}

func loadPolicyState(database *gorm.DB) (PolicyState, Policy, error) {
	state, err := readPolicy(database)
	if err != nil {
		return PolicyState{}, Policy{}, err
	}
	policy, err := loadPolicy(database)
	if err != nil {
		return PolicyState{}, Policy{}, err
	}
	return state, policy, nil
}

func lockPolicyRow(database *gorm.DB) (PolicyState, error) {
	var row policyRow
	err := database.Raw(`
		SELECT state, revision, updated_at, updated_by::text AS updated_by,
		       activated_at, activated_by::text AS activated_by, activation_fingerprint
		FROM access_policy
		WHERE id
		FOR UPDATE`).Scan(&row).Error
	if err != nil {
		return PolicyState{}, fmt.Errorf("lock access policy: %w", err)
	}
	if row.State == "" {
		return PolicyState{}, fmt.Errorf("%w: access policy row is missing", ErrInvalidPolicy)
	}
	return PolicyState(row), nil
}

func validatePolicyTargets(database *gorm.DB, current, proposed Policy) error {
	var ceilings []struct {
		Role       string `gorm:"column:role_name"`
		Permission string `gorm:"column:permission"`
	}
	if err := database.Raw("SELECT role_name, permission FROM role_permissions").Scan(&ceilings).Error; err != nil {
		return fmt.Errorf("read built-in role ceilings: %w", err)
	}
	allowed := make(map[string]bool, len(ceilings))
	for _, ceiling := range ceilings {
		allowed[ceiling.Role+"\x00"+ceiling.Permission] = true
	}
	for _, grant := range flattenPolicyGrants(proposed) {
		if builtinRoles[grant.Role] && !allowed[grant.Role+"\x00"+string(grant.Permission)] {
			return fmt.Errorf("%w: %s %s %s",
				ErrGrantExceedsCeiling, grant.Role, grant.AccessTag, grant.Permission)
		}
	}

	proposedCustom := customRoleNames(proposed)
	for role := range customRoleNames(current) {
		if proposedCustom[role] {
			continue
		}
		var assigned int64
		if err := database.Raw(
			"SELECT count(*) FROM user_roles WHERE role_name = ?", role,
		).Scan(&assigned).Error; err != nil {
			return fmt.Errorf("count role assignments for %s: %w", role, err)
		}
		if assigned > 0 {
			return fmt.Errorf("%w: %s is assigned to %d users", ErrRoleInUse, role, assigned)
		}
	}
	for role := range proposedCustom {
		if customRoleNames(current)[role] {
			continue
		}
		var managed []bool
		if err := database.Raw(
			"SELECT policy_managed FROM roles WHERE name = ?", role,
		).Scan(&managed).Error; err != nil {
			return fmt.Errorf("check existing role %s: %w", role, err)
		}
		if len(managed) == 0 || managed[0] {
			continue
		}
		return fmt.Errorf("%w: role %s is managed outside the policy", ErrInvalidPolicy, role)
	}
	return nil
}

func customRoleNames(policy Policy) map[string]bool {
	names := make(map[string]bool)
	for _, role := range policy.Roles {
		if !builtinRoles[role.Name] {
			names[role.Name] = true
		}
	}
	return names
}

func diffPolicies(current, proposed Policy) PolicyDiff {
	currentRoles := customRoleNames(current)
	proposedRoles := customRoleNames(proposed)
	diff := PolicyDiff{
		AddedRoles:    make([]string, 0),
		RemovedRoles:  make([]string, 0),
		AddedGrants:   make([]Grant, 0),
		RemovedGrants: make([]Grant, 0),
	}
	for role := range proposedRoles {
		if !currentRoles[role] {
			diff.AddedRoles = append(diff.AddedRoles, role)
		}
	}
	for role := range currentRoles {
		if !proposedRoles[role] {
			diff.RemovedRoles = append(diff.RemovedRoles, role)
		}
	}
	slices.Sort(diff.AddedRoles)
	slices.Sort(diff.RemovedRoles)

	currentGrants := flattenPolicyGrants(current)
	proposedGrants := flattenPolicyGrants(proposed)
	currentSet := make(map[Grant]bool, len(currentGrants))
	for _, grant := range currentGrants {
		currentSet[grant] = true
	}
	proposedSet := make(map[Grant]bool, len(proposedGrants))
	for _, grant := range proposedGrants {
		proposedSet[grant] = true
	}
	for _, grant := range proposedGrants {
		if !currentSet[grant] {
			diff.AddedGrants = append(diff.AddedGrants, grant)
		}
	}
	for _, grant := range currentGrants {
		if !proposedSet[grant] {
			diff.RemovedGrants = append(diff.RemovedGrants, grant)
		}
	}
	slices.SortFunc(diff.AddedGrants, compareGrants)
	slices.SortFunc(diff.RemovedGrants, compareGrants)
	return diff
}

func loadPolicyAccountImpacts(database *gorm.DB, current, proposed Policy) ([]PolicyAccountImpact, error) {
	currentByRole := grantsByRole(current)
	proposedByRole := grantsByRole(proposed)
	changedRoles := make([]string, 0)
	roleNames := make(map[string]bool)
	for role := range currentByRole {
		roleNames[role] = true
	}
	for role := range proposedByRole {
		roleNames[role] = true
	}
	for role := range roleNames {
		if !grantsEqual(currentByRole[role], proposedByRole[role]) {
			changedRoles = append(changedRoles, role)
		}
	}
	if len(changedRoles) == 0 {
		return []PolicyAccountImpact{}, nil
	}
	slices.Sort(changedRoles)

	var users []policyUserRow
	if err := database.Raw(`
		SELECT users.id::text AS id, users.display_name
		FROM users
		WHERE users.status = 'ACTIVE'
		  AND users.id IN (SELECT user_id FROM user_roles WHERE role_name IN ?)
		ORDER BY users.display_name, users.id`, changedRoles).Scan(&users).Error; err != nil {
		return nil, fmt.Errorf("load policy affected accounts: %w", err)
	}
	if len(users) == 0 {
		return []PolicyAccountImpact{}, nil
	}
	userIDs := make([]string, 0, len(users))
	for _, user := range users {
		userIDs = append(userIDs, user.ID)
	}
	var assignments []userRoleRow
	if err := database.Raw(`
		SELECT user_id::text AS user_id, role_name
		FROM user_roles
		WHERE user_id IN ?
		ORDER BY user_id, role_name`, userIDs).Scan(&assignments).Error; err != nil {
		return nil, fmt.Errorf("load policy affected roles: %w", err)
	}
	rolesByUser := make(map[string][]string, len(users))
	for _, assignment := range assignments {
		rolesByUser[assignment.UserID] = append(rolesByUser[assignment.UserID], assignment.RoleName)
	}

	impacts := make([]PolicyAccountImpact, 0)
	for _, user := range users {
		roles := rolesByUser[user.ID]
		currentGrants := effectiveGrantsForRoles(roles, currentByRole)
		proposedGrants := effectiveGrantsForRoles(roles, proposedByRole)
		added := make([]Grant, 0)
		removed := make([]Grant, 0)
		for grant := range proposedGrants {
			if _, present := currentGrants[grant]; !present {
				added = append(added, proposedGrants[grant])
			}
		}
		for grant := range currentGrants {
			if _, present := proposedGrants[grant]; !present {
				removed = append(removed, currentGrants[grant])
			}
		}
		if len(added) == 0 && len(removed) == 0 {
			continue
		}
		slices.SortFunc(added, compareGrants)
		slices.SortFunc(removed, compareGrants)
		impacts = append(impacts, PolicyAccountImpact{
			UserID:        user.ID,
			DisplayName:   user.DisplayName,
			Roles:         roles,
			AddedGrants:   added,
			RemovedGrants: removed,
		})
	}
	return impacts, nil
}

func effectiveGrantsForRoles(roles []string, byRole map[string][]Grant) map[effectiveGrantKey]Grant {
	result := make(map[effectiveGrantKey]Grant)
	for _, role := range roles {
		for _, grant := range byRole[role] {
			key := effectiveGrantKey{AccessTag: grant.AccessTag, Permission: grant.Permission}
			if _, present := result[key]; !present {
				result[key] = grant
			}
		}
	}
	return result
}

func grantsByRole(policy Policy) map[string][]Grant {
	result := make(map[string][]Grant, len(policy.Roles))
	for _, grant := range flattenPolicyGrants(policy) {
		result[grant.Role] = append(result[grant.Role], grant)
	}
	return result
}

func grantsEqual(left, right []Grant) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func fingerprintPolicyPreview(
	state PolicyState, current, proposed Policy, diff PolicyDiff, accounts []PolicyAccountImpact,
) string {
	encoded, _ := json.Marshal(policyPreviewFingerprintInput{
		State:            state.State,
		Revision:         state.Revision,
		Current:          current,
		Proposed:         proposed,
		Diff:             diff,
		AffectedAccounts: accounts,
	})
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func reconcileRoles(database *gorm.DB, current, proposed Policy, diff PolicyDiff) error {
	for _, role := range diff.RemovedRoles {
		if err := database.Exec(
			"DELETE FROM role_permissions WHERE role_name = ?", role,
		).Error; err != nil {
			return fmt.Errorf("delete custom role permissions %s: %w", role, err)
		}
		if err := database.Exec("DELETE FROM roles WHERE name = ?", role).Error; err != nil {
			return fmt.Errorf("delete custom role %s: %w", role, err)
		}
	}
	currentCustom := customRoleNames(current)
	proposedGrants := grantsByRole(proposed)
	for _, role := range proposed.Roles {
		if builtinRoles[role.Name] {
			continue
		}
		if !currentCustom[role.Name] {
			if err := database.Exec(`
				INSERT INTO roles (name, description, policy_managed) VALUES (?, ?, true)`,
				role.Name, customRoleDescription).Error; err != nil {
				return fmt.Errorf("create custom role %s: %w", role.Name, err)
			}
		}
		permissions := make([]string, 0)
		seen := make(map[Action]bool)
		for _, grant := range proposedGrants[role.Name] {
			if !seen[grant.Permission] {
				seen[grant.Permission] = true
				permissions = append(permissions, string(grant.Permission))
			}
		}
		slices.Sort(permissions)
		if err := database.Exec(
			"DELETE FROM role_permissions WHERE role_name = ?", role.Name,
		).Error; err != nil {
			return fmt.Errorf("clear custom role permissions %s: %w", role.Name, err)
		}
		for _, permission := range permissions {
			if err := database.Exec(
				"INSERT INTO role_permissions (role_name, permission) VALUES (?, ?)",
				role.Name, permission,
			).Error; err != nil {
				return fmt.Errorf("grant custom role permission %s to %s: %w", permission, role.Name, err)
			}
		}
	}
	return nil
}

func replacePolicyGrants(database *gorm.DB, grants []Grant) error {
	builtinNames := make([]string, 0, len(builtinRoles))
	for name := range builtinRoles {
		builtinNames = append(builtinNames, name)
	}
	slices.Sort(builtinNames)
	placeholders := make([]string, len(builtinNames))
	arguments := make([]any, 0, len(builtinNames))
	for index, name := range builtinNames {
		placeholders[index] = "?"
		arguments = append(arguments, name)
	}
	query := "DELETE FROM access_grants WHERE role_name IN (SELECT name FROM roles WHERE policy_managed) " +
		"OR role_name IN (" + strings.Join(placeholders, ", ") + ")"
	if err := database.Exec(query, arguments...).Error; err != nil {
		return fmt.Errorf("clear policy access grants: %w", err)
	}
	return insertGrantRows(database, grants)
}

func insertGrantRows(database *gorm.DB, grants []Grant) error {
	if len(grants) == 0 {
		return nil
	}
	placeholders := make([]string, len(grants))
	arguments := make([]any, 0, len(grants)*3)
	for index, grant := range grants {
		placeholders[index] = "(?, ?, ?)"
		arguments = append(arguments, grant.Role, grant.AccessTag, string(grant.Permission))
	}
	insert := "INSERT INTO access_grants (role_name, access_tag, permission) VALUES " +
		strings.Join(placeholders, ", ")
	if err := database.Exec(insert, arguments...).Error; err != nil {
		return fmt.Errorf("write access grants: %w", err)
	}
	return nil
}

func flattenPolicyGrants(policy Policy) []Grant {
	grants := make([]Grant, 0)
	for _, role := range policy.Roles {
		for _, tag := range role.Grants {
			for _, permission := range tag.Permissions {
				grants = append(grants, Grant{
					Role: role.Name, AccessTag: tag.AccessTag, Permission: permission,
				})
			}
		}
	}
	slices.SortFunc(grants, compareGrants)
	return grants
}

func groupGrantsByTag(grants []Grant) []TagGrants {
	if len(grants) == 0 {
		return []TagGrants{}
	}
	sorted := slices.Clone(grants)
	slices.SortFunc(sorted, compareGrants)
	grouped := make([]TagGrants, 0)
	for _, grant := range sorted {
		if len(grouped) == 0 || grouped[len(grouped)-1].AccessTag != grant.AccessTag {
			grouped = append(grouped, TagGrants{
				AccessTag: grant.AccessTag, Permissions: []Action{},
			})
		}
		grouped[len(grouped)-1].Permissions = append(
			grouped[len(grouped)-1].Permissions, grant.Permission,
		)
	}
	return grouped
}

func policyAuditEvent(actor PolicyActor, action string) audit.Event {
	event := audit.Event{
		EventName:     policyAuditEventName,
		EventCategory: "AUTHORIZATION",
		EventOutcome:  "SUCCESS",
		ActorType:     "SYSTEM",
		RequestID:     actor.RequestID,
		TargetType:    "ACCESS_POLICY",
		TargetID:      "access_policy",
		Action:        action,
	}
	userID := strings.ToLower(actor.UserID)
	if audit.ValidID(userID) {
		event.ActorType = "USER"
		event.ActorID = &userID
	}
	sessionID := strings.ToLower(actor.SessionID)
	if audit.ValidID(sessionID) {
		event.ActorSessionID = &sessionID
	}
	if normalized := normalizeIP(actor.SourceIP); normalized != nil {
		event.SourceIP = normalized
	}
	return event
}

func normalizeIP(address net.IP) net.IP {
	if address == nil {
		return nil
	}
	if ipv4 := address.To4(); ipv4 != nil {
		return ipv4
	}
	return address
}

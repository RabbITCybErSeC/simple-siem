package access

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"gorm.io/gorm"
)

const policyAuditEventName = "simple_siem.access.policy_changed"

var accessTagPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

var builtinRoles = map[string]bool{
	"ADMIN":             true,
	"SECURITY_ENGINEER": true,
	"ANALYST":           true,
	"READ_ONLY":         true,
	"SERVICE":           true,
	"GLOBAL_AUDITOR":    true,
}

var scopedActions = map[Action]bool{
	ActionCaseRead:  true,
	ActionAlertRead: true,
	ActionCaseWrite: true,
	ActionCaseClose: true,
	ActionCaseMerge: true,
}

type policyRow struct {
	State                 string     `gorm:"column:state"`
	Revision              int64      `gorm:"column:revision"`
	UpdatedAt             time.Time  `gorm:"column:updated_at"`
	UpdatedBy             *string    `gorm:"column:updated_by"`
	ActivatedAt           *time.Time `gorm:"column:activated_at"`
	ActivatedBy           *string    `gorm:"column:activated_by"`
	ActivationFingerprint *string    `gorm:"column:activation_fingerprint"`
}

type grantRow struct {
	Role       string `gorm:"column:role_name"`
	AccessTag  string `gorm:"column:access_tag"`
	Permission string `gorm:"column:permission"`
}

type alertInventoryRow struct {
	DetectionID      string `gorm:"column:detection_id"`
	DetectionVersion string `gorm:"column:detection_version"`
	Classification   string `gorm:"column:access_classification"`
	Tags             string `gorm:"column:access_tags"`
	Count            int64  `gorm:"column:count"`
}

type caseInventoryRow struct {
	DetectionID    string `gorm:"column:detection_id"`
	Classification string `gorm:"column:access_classification"`
	Tags           string `gorm:"column:access_tags"`
	Count          int64  `gorm:"column:count"`
}

type affectedRow struct {
	UserID string `gorm:"column:user_id"`
	Action string `gorm:"column:action"`
}

type accountRow struct {
	UserID      string `gorm:"column:id"`
	DisplayName string `gorm:"column:display_name"`
	RoleNames   string `gorm:"column:role_names"`
}

type scopeRow struct {
	State     string `gorm:"column:state"`
	CaseRead  string `gorm:"column:case_read"`
	AlertRead string `gorm:"column:alert_read"`
	CaseWrite string `gorm:"column:case_write"`
	CaseClose string `gorm:"column:case_close"`
	CaseMerge string `gorm:"column:case_merge"`
}

// ValidTag reports whether tag is a canonical access tag.
func ValidTag(tag string) bool {
	return accessTagPattern.MatchString(tag)
}

// NormalizeTags validates tags and returns them in canonical sorted order.
func NormalizeTags(tags []string) ([]string, error) {
	normalized := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		if !ValidTag(tag) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidTag, tag)
		}
		if _, present := seen[tag]; present {
			return nil, fmt.Errorf("%w: duplicate %q", ErrInvalidTag, tag)
		}
		seen[tag] = struct{}{}
		normalized = append(normalized, tag)
	}
	slices.Sort(normalized)
	return normalized, nil
}

// SnapshotFromTags turns manifest or proposal tags into the stored snapshot.
// An absent or empty list is intentionally unresolved, never an empty allow.
func SnapshotFromTags(tags []string) (Snapshot, error) {
	if len(tags) == 0 {
		return Snapshot{Classification: ClassificationUnclassified, Tags: []string{}}, nil
	}
	normalized, err := NormalizeTags(tags)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Classification: ClassificationClassified, Tags: normalized}, nil
}

// MergeSnapshots unions tags and keeps the more restrictive classification, so
// neither a retrigger nor a legacy manifest can weaken an existing snapshot.
func MergeSnapshots(existing, incoming Snapshot) Snapshot {
	tags := make([]string, 0, len(existing.Tags)+len(incoming.Tags))
	seen := make(map[string]struct{}, cap(tags))
	for _, tag := range append(slices.Clone(existing.Tags), incoming.Tags...) {
		if _, present := seen[tag]; present {
			continue
		}
		seen[tag] = struct{}{}
		tags = append(tags, tag)
	}
	slices.Sort(tags)

	var classification Classification
	switch existing.Classification {
	case ClassificationClassified:
		switch incoming.Classification {
		case ClassificationClassified:
			classification = ClassificationClassified
		case ClassificationUnclassified:
			classification = ClassificationUnclassified
		default:
			classification = ClassificationInvalid
		}
	case ClassificationUnclassified:
		classification = ClassificationUnclassified
	default:
		classification = ClassificationInvalid
	}
	return Snapshot{Classification: classification, Tags: tags}
}

// LockPolicy locks the policy row for the rest of a write transaction, so a
// concurrent grant change cannot land between the scope check and the write.
// It returns the locked policy state.
func LockPolicy(database *gorm.DB) (string, error) {
	var state string
	err := database.Raw("SELECT state FROM access_policy WHERE id FOR SHARE").Scan(&state).Error
	if err != nil {
		return "", fmt.Errorf("lock access policy: %w", err)
	}
	if state == "" {
		return "", fmt.Errorf("%w: access policy row is missing", ErrInvalidPolicy)
	}
	return state, nil
}

// LoadScope evaluates the actor's allowed tags for every scoped action in one
// read. In PREVIEW the returned scope is inactive and every condition is empty.
func LoadScope(ctx context.Context, database *gorm.DB, actorUserID string) (ActorScope, error) {
	var actorValue any
	if actorUserID != "" {
		actorValue = actorUserID
	}
	var row scopeRow
	err := database.WithContext(ctx).Raw(`
		WITH policy AS (SELECT state FROM access_policy WHERE id),
		     actor AS (SELECT NULLIF(?, '')::uuid AS user_id)
		SELECT policy.state,
		       CASE WHEN policy.state = 'ACTIVE' THEN access_allowed_tags(actor.user_id, 'case:read')::text ELSE '[]' END AS case_read,
		       CASE WHEN policy.state = 'ACTIVE' THEN access_allowed_tags(actor.user_id, 'alert:read')::text ELSE '[]' END AS alert_read,
		       CASE WHEN policy.state = 'ACTIVE' THEN access_allowed_tags(actor.user_id, 'case:write')::text ELSE '[]' END AS case_write,
		       CASE WHEN policy.state = 'ACTIVE' THEN access_allowed_tags(actor.user_id, 'case:close')::text ELSE '[]' END AS case_close,
		       CASE WHEN policy.state = 'ACTIVE' THEN access_allowed_tags(actor.user_id, 'case:merge')::text ELSE '[]' END AS case_merge
		FROM policy CROSS JOIN actor`, actorValue).Scan(&row).Error
	if err != nil {
		return ActorScope{}, fmt.Errorf("load access scope: %w", err)
	}
	if row.State == "" {
		return ActorScope{}, fmt.Errorf("%w: access policy row is missing", ErrInvalidPolicy)
	}
	if row.State != PolicyStateActive {
		return ActorScope{}, nil
	}
	return ActorScope{
		active: true,
		allowedTags: map[Action]string{
			ActionCaseRead:  row.CaseRead,
			ActionAlertRead: row.AlertRead,
			ActionCaseWrite: row.CaseWrite,
			ActionCaseClose: row.CaseClose,
			ActionCaseMerge: row.CaseMerge,
		},
	}, nil
}

// Active reports whether the scope enforces an ACTIVE access policy.
func (scope ActorScope) Active() bool {
	return scope.active
}

// AllowedTags returns the canonical JSON tag array for action.
func (scope ActorScope) AllowedTags(action Action) string {
	if !scope.active {
		return "[]"
	}
	if tags, ok := scope.allowedTags[action]; ok && tags != "" {
		return tags
	}
	return "[]"
}

// CaseCondition returns the SQL predicate that allows the case named by
// caseIDExpression for action. A case requires at least one linked alert, every
// linked alert classified, and every alert tag allowed for the action.
func (scope ActorScope) CaseCondition(caseIDExpression string, action Action) (string, []any) {
	if !scope.active {
		return "", nil
	}
	condition := `(EXISTS (
		SELECT 1 FROM case_alerts AS scope_case_links
		WHERE scope_case_links.case_id = ` + caseIDExpression + `
	) AND NOT EXISTS (
		SELECT 1
		FROM case_alerts AS scope_case_links
		JOIN alerts AS scope_case_alerts ON scope_case_alerts.id = scope_case_links.alert_id
		WHERE scope_case_links.case_id = ` + caseIDExpression + `
		  AND (
			scope_case_alerts.access_classification <> 'CLASSIFIED'
			OR NOT (scope_case_alerts.access_tags <@ ?::jsonb)
		  )
	))`
	return condition, []any{scope.AllowedTags(action)}
}

// AlertCondition returns the SQL predicate that allows the alert named by
// alertAlias. An unlinked alert uses its own snapshot; a linked alert requires
// every alert of its containing case to satisfy both alert:read and case:read.
func (scope ActorScope) AlertCondition(alertAlias string) (string, []any) {
	if !scope.active {
		return "", nil
	}
	alertRead := scope.AllowedTags(ActionAlertRead)
	condition := `(
		(
			NOT EXISTS (
				SELECT 1 FROM case_alerts AS scope_alert_links
				WHERE scope_alert_links.alert_id = ` + alertAlias + `.id
			)
			AND ` + alertAlias + `.access_classification = 'CLASSIFIED'
			AND ` + alertAlias + `.access_tags <@ ?::jsonb
		)
		OR EXISTS (
			SELECT 1
			FROM case_alerts AS scope_alert_links
			WHERE scope_alert_links.alert_id = ` + alertAlias + `.id
			  AND NOT EXISTS (
				SELECT 1
				FROM case_alerts AS scope_case_links
				JOIN alerts AS scope_case_alerts ON scope_case_alerts.id = scope_case_links.alert_id
				WHERE scope_case_links.case_id = scope_alert_links.case_id
				  AND (
					scope_case_alerts.access_classification <> 'CLASSIFIED'
					OR NOT (scope_case_alerts.access_tags <@ ?::jsonb)
					OR NOT (scope_case_alerts.access_tags <@ ?::jsonb)
				  )
			  )
		)
	)`
	return condition, []any{alertRead, alertRead, scope.AllowedTags(ActionCaseRead)}
}

// Allows evaluates one requirement and action through the PostgreSQL predicate.
func Allows(ctx context.Context, database *gorm.DB, actorUserID string, requirement Snapshot, action Action) (bool, error) {
	if actorUserID == "" {
		return false, nil
	}
	tags := requirement.Tags
	if tags == nil {
		tags = []string{}
	}
	encoded, err := json.Marshal(tags)
	if err != nil {
		return false, fmt.Errorf("encode access tags: %w", err)
	}
	var allowed bool
	err = database.WithContext(ctx).Raw(
		"SELECT access_allows(?::uuid, ?::jsonb, ?, ?)",
		actorUserID, string(encoded), string(requirement.Classification), string(action),
	).Scan(&allowed).Error
	if err != nil {
		return false, fmt.Errorf("evaluate access scope: %w", err)
	}
	return allowed, nil
}

// CurrentPolicy reads the staged policy singleton without changing it.
func CurrentPolicy(ctx context.Context, database *gorm.DB) (PolicyState, error) {
	return readPolicy(database.WithContext(ctx))
}

// AuditCondition returns the SQL predicate that limits audit_events rows
// visible to the active scope. Visible resource id sets are uncorrelated
// subqueries so PostgreSQL evaluates them once per query instead of once per
// audit row, and hidden identifiers or totals never reach totals or pages.
func (scope ActorScope) AuditCondition(alias string) (string, []any) {
	if !scope.active {
		return "", nil
	}
	caseCondition, caseArguments := scope.CaseCondition("audit_case.id", ActionCaseRead)
	alertCondition, alertArguments := scope.AlertCondition("audit_alert")
	caseIDs := "(SELECT audit_case.id::text FROM cases AS audit_case WHERE " + caseCondition + ")"
	alertIDs := "(SELECT audit_alert.id::text FROM alerts AS audit_alert WHERE " + alertCondition + ")"
	readableCaseCondition, readableCaseFilterArguments := scope.CaseCondition("audit_readable_case.id", ActionCaseRead)
	readableAlertCondition, readableAlertFilterArguments := scope.AlertCondition("audit_readable_alert")
	caseAlertReadableIDs := "(SELECT audit_readable_case.id::text FROM cases AS audit_readable_case WHERE " +
		readableCaseCondition +
		" AND NOT EXISTS (SELECT 1 FROM case_alerts AS audit_readable_link " +
		"JOIN alerts AS audit_readable_alert ON audit_readable_alert.id = audit_readable_link.alert_id " +
		"WHERE audit_readable_link.case_id = audit_readable_case.id AND NOT " +
		readableAlertCondition + "))"
	readableCaseArguments := append(append([]any{}, readableCaseFilterArguments...), readableAlertFilterArguments...)

	changes := "COALESCE(" + alias + ".changes, '{}'::jsonb)"
	conditions := make([]string, 0, 7)
	arguments := make([]any, 0, 24)
	add := func(condition string, conditionArguments []any) {
		conditions = append(conditions, condition)
		arguments = append(arguments, conditionArguments...)
	}

	add("("+alias+".target_type NOT IN ('CASE', 'ALERT')"+
		" OR ("+alias+".target_type = 'CASE' AND "+alias+".target_id IN "+caseIDs+")"+
		" OR ("+alias+".target_type = 'ALERT' AND "+alias+".target_id IN "+alertIDs+"))",
		append(append([]any{}, caseArguments...), alertArguments...))

	for _, key := range []string{"caseId", "previousCaseId"} {
		value := changes + "->>'" + key + "'"
		add("("+value+" IS NULL OR "+value+" = '' OR "+value+" IN "+caseIDs+")", caseArguments)
	}
	for _, key := range []string{"alertId", "previousAlertId"} {
		value := changes + "->>'" + key + "'"
		add("("+value+" IS NULL OR "+value+" = '' OR "+value+" IN "+alertIDs+")", alertArguments)
	}

	overrides := changes + "->'overrides'"
	add("(NOT jsonb_exists("+changes+", 'overrides') OR (jsonb_typeof("+overrides+") = 'array' AND NOT EXISTS ("+
		"SELECT 1 FROM jsonb_array_elements("+overrides+") AS audit_override "+
		"WHERE COALESCE(audit_override->>'alertId', '') <> '' AND NOT ("+
		"audit_override->>'alertId' IN "+alertIDs+"))))",
		alertArguments)

	alertCount := changes + "->>'alertCount'"
	add("(NOT jsonb_exists("+changes+", 'alertCount') OR "+alertCount+" = '0' OR ("+
		alias+".target_type = 'CASE' AND "+alias+".target_id IN "+caseAlertReadableIDs+"))",
		readableCaseArguments)

	return "(" + strings.Join(conditions, " AND ") + ")", arguments
}

// ListGrants returns every scoped grant in deterministic order.
func ListGrants(ctx context.Context, database *gorm.DB) ([]Grant, error) {
	return listGrants(database.WithContext(ctx))
}

// ReplaceGrants atomically replaces the staged grants at one expected policy
// revision, validates built-in ceilings, advances the revision, and audits it.
func ReplaceGrants(ctx context.Context, database *gorm.DB, actorUserID string, expectedRevision int64, grants []Grant) (PolicyState, error) {
	normalized, err := normalizeGrants(grants)
	if err != nil {
		return PolicyState{}, err
	}

	var state PolicyState
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current policyRow
		err := tx.Raw(`
			SELECT state, revision, updated_at, updated_by::text AS updated_by
			FROM access_policy
			WHERE id
			FOR UPDATE`).Scan(&current).Error
		if err != nil {
			return fmt.Errorf("lock access policy: %w", err)
		}
		if current.State == "" {
			return fmt.Errorf("%w: access policy row is missing", ErrInvalidPolicy)
		}
		if current.Revision != expectedRevision {
			return fmt.Errorf("%w: policy is at revision %d, expected %d",
				ErrRevisionConflict, current.Revision, expectedRevision)
		}
		if err := validateGrantTargets(tx, normalized); err != nil {
			return err
		}

		if err := tx.Exec("DELETE FROM access_grants").Error; err != nil {
			return fmt.Errorf("clear access grants: %w", err)
		}
		if len(normalized) > 0 {
			placeholders := make([]string, len(normalized))
			arguments := make([]any, 0, len(normalized)*3)
			for index, grant := range normalized {
				placeholders[index] = "(?, ?, ?)"
				arguments = append(arguments, grant.Role, grant.AccessTag, string(grant.Permission))
			}
			insert := "INSERT INTO access_grants (role_name, access_tag, permission) VALUES " +
				strings.Join(placeholders, ", ")
			if err := tx.Exec(insert, arguments...).Error; err != nil {
				return fmt.Errorf("write access grants: %w", err)
			}
		}

		var actorValue any
		if actorUserID != "" {
			actorValue = actorUserID
		}
		if err := tx.Exec(
			"UPDATE access_policy SET revision = ?, updated_at = now(), updated_by = ? WHERE id",
			current.Revision+1, actorValue,
		).Error; err != nil {
			return fmt.Errorf("record access policy actor: %w", err)
		}
		updated, err := readPolicy(tx)
		if err != nil {
			return err
		}
		state = updated

		actorType := "SYSTEM"
		var actorID *string
		if actorUserID != "" {
			actorType = "USER"
			actorID = &actorUserID
		}
		changes := map[string]any{
			"revision":   updated.Revision,
			"grantCount": len(normalized),
			"grants":     auditGrants(normalized),
		}
		if err := audit.Record(tx, audit.Event{
			EventName:     policyAuditEventName,
			EventCategory: "AUTHORIZATION",
			EventOutcome:  "SUCCESS",
			ActorType:     actorType,
			ActorID:       actorID,
			TargetType:    "ACCESS_POLICY",
			TargetID:      "access_policy",
			Action:        "replace_grants",
			Changes:       changes,
		}); err != nil {
			return fmt.Errorf("%w: %v", ErrPolicyAuditUnavailable, err)
		}
		return nil
	})
	if err != nil {
		return PolicyState{}, err
	}
	return state, nil
}

// LoadInventory groups stored alerts and derived case requirements by
// detection and version without rewriting or mapping legacy records.
func LoadInventory(ctx context.Context, database *gorm.DB) (Inventory, error) {
	return loadInventory(database.WithContext(ctx))
}

// LoadPreview reads the staged policy, grants, historical inventory, and the
// accounts that would lose currently held scoped actions.
func LoadPreview(ctx context.Context, database *gorm.DB) (Preview, error) {
	var preview Preview
	err := database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		current, err := loadPreview(tx)
		if err != nil {
			return err
		}
		preview = current
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Preview{}, err
	}
	return preview, nil
}

func loadPreview(database *gorm.DB) (Preview, error) {
	state, err := readPolicy(database)
	if err != nil {
		return Preview{}, err
	}
	grants, err := listGrants(database)
	if err != nil {
		return Preview{}, err
	}
	inventory, err := loadInventory(database)
	if err != nil {
		return Preview{}, err
	}
	accounts, err := loadAffectedAccounts(database)
	if err != nil {
		return Preview{}, err
	}
	preview := Preview{
		State:            state,
		Grants:           grants,
		Inventory:        inventory,
		AffectedAccounts: accounts,
	}
	for _, entry := range inventory.Alerts {
		if entry.Classification != ClassificationClassified {
			preview.UnresolvedAlerts += entry.Count
		}
	}
	for _, entry := range inventory.Cases {
		if entry.Classification != ClassificationClassified {
			preview.UnresolvedCases += entry.Count
		}
	}
	preview.Fingerprint = fingerprintPreview(preview)
	return preview, nil
}

func loadInventory(database *gorm.DB) (Inventory, error) {
	alerts, err := loadAlertInventory(database)
	if err != nil {
		return Inventory{}, err
	}
	cases, err := loadCaseInventory(database)
	if err != nil {
		return Inventory{}, err
	}
	return Inventory{Alerts: alerts, Cases: cases}, nil
}

func readPolicy(database *gorm.DB) (PolicyState, error) {
	var row policyRow
	err := database.Raw(`
		SELECT state, revision, updated_at, updated_by::text AS updated_by,
		       activated_at, activated_by::text AS activated_by, activation_fingerprint
		FROM access_policy
		WHERE id`).Scan(&row).Error
	if err != nil {
		return PolicyState{}, fmt.Errorf("read access policy: %w", err)
	}
	if row.State == "" {
		return PolicyState{}, fmt.Errorf("%w: access policy row is missing", ErrInvalidPolicy)
	}
	return PolicyState(row), nil
}

func listGrants(database *gorm.DB) ([]Grant, error) {
	var rows []grantRow
	err := database.Raw(`
		SELECT role_name, access_tag, permission
		FROM access_grants
		ORDER BY role_name, access_tag, permission`).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("list access grants: %w", err)
	}
	grants := make([]Grant, 0, len(rows))
	for _, row := range rows {
		grants = append(grants, Grant{
			Role:       row.Role,
			AccessTag:  row.AccessTag,
			Permission: Action(row.Permission),
		})
	}
	return grants, nil
}

func normalizeGrants(grants []Grant) ([]Grant, error) {
	normalized := make([]Grant, 0, len(grants))
	seen := make(map[Grant]struct{}, len(grants))
	for _, grant := range grants {
		if grant.Role == "" {
			return nil, fmt.Errorf("%w: role is required", ErrInvalidPolicy)
		}
		if !ValidTag(grant.AccessTag) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidTag, grant.AccessTag)
		}
		if !scopedActions[grant.Permission] {
			return nil, fmt.Errorf("%w: %q", ErrInvalidAction, grant.Permission)
		}
		if _, present := seen[grant]; present {
			return nil, fmt.Errorf("%w: duplicate grant %+v", ErrInvalidPolicy, grant)
		}
		seen[grant] = struct{}{}
		normalized = append(normalized, grant)
	}
	slices.SortFunc(normalized, compareGrants)
	return normalized, nil
}

func compareGrants(left, right Grant) int {
	if order := strings.Compare(left.Role, right.Role); order != 0 {
		return order
	}
	if order := strings.Compare(left.AccessTag, right.AccessTag); order != 0 {
		return order
	}
	return strings.Compare(string(left.Permission), string(right.Permission))
}

func validateGrantTargets(database *gorm.DB, grants []Grant) error {
	if len(grants) == 0 {
		return nil
	}
	var roles []string
	if err := database.Raw("SELECT name FROM roles").Scan(&roles).Error; err != nil {
		return fmt.Errorf("read roles: %w", err)
	}
	knownRoles := make(map[string]bool, len(roles))
	for _, role := range roles {
		knownRoles[role] = true
	}

	type rolePermission struct {
		Role       string `gorm:"column:role_name"`
		Permission string `gorm:"column:permission"`
	}
	var ceilings []rolePermission
	if err := database.Raw("SELECT role_name, permission FROM role_permissions").Scan(&ceilings).Error; err != nil {
		return fmt.Errorf("read built-in role ceilings: %w", err)
	}
	allowed := make(map[rolePermission]bool, len(ceilings))
	for _, ceiling := range ceilings {
		allowed[ceiling] = true
	}

	for _, grant := range grants {
		if !knownRoles[grant.Role] {
			return fmt.Errorf("%w: %s", ErrUnknownRole, grant.Role)
		}
		if builtinRoles[grant.Role] && !allowed[rolePermission{Role: grant.Role, Permission: string(grant.Permission)}] {
			return fmt.Errorf("%w: %s %s %s",
				ErrGrantExceedsCeiling, grant.Role, grant.AccessTag, grant.Permission)
		}
	}
	return nil
}

func auditGrants(grants []Grant) []map[string]any {
	audited := make([]map[string]any, len(grants))
	for index, grant := range grants {
		audited[index] = map[string]any{
			"role":       grant.Role,
			"accessTag":  grant.AccessTag,
			"permission": string(grant.Permission),
		}
	}
	return audited
}

func loadAlertInventory(database *gorm.DB) ([]AlertInventoryEntry, error) {
	var rows []alertInventoryRow
	err := database.Raw(`
		SELECT detection_id, detection_version, access_classification,
		       access_tags::text AS access_tags, count(*) AS count
		FROM alerts
		GROUP BY detection_id, detection_version, access_classification, access_tags
		ORDER BY detection_id, detection_version, access_classification, access_tags::text`).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("load alert access inventory: %w", err)
	}
	entries := make([]AlertInventoryEntry, 0, len(rows))
	for _, row := range rows {
		tags, err := decodeTags(row.Tags)
		if err != nil {
			return nil, fmt.Errorf("decode alert inventory tags: %w", err)
		}
		entries = append(entries, AlertInventoryEntry{
			DetectionID:      row.DetectionID,
			DetectionVersion: row.DetectionVersion,
			Classification:   Classification(row.Classification),
			Tags:             tags,
			Count:            row.Count,
		})
	}
	return entries, nil
}

func loadCaseInventory(database *gorm.DB) ([]CaseInventoryEntry, error) {
	var rows []caseInventoryRow
	err := database.Raw(`
		SELECT cases.detection_id,
		       case_access_requirements.access_classification,
		       case_access_requirements.access_tags::text AS access_tags,
		       count(*) AS count
		FROM cases
		JOIN case_access_requirements ON case_access_requirements.case_id = cases.id
		GROUP BY cases.detection_id,
		         case_access_requirements.access_classification,
		         case_access_requirements.access_tags
		ORDER BY cases.detection_id,
		         case_access_requirements.access_classification,
		         case_access_requirements.access_tags::text`).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("load case access inventory: %w", err)
	}
	entries := make([]CaseInventoryEntry, 0, len(rows))
	for _, row := range rows {
		tags, err := decodeTags(row.Tags)
		if err != nil {
			return nil, fmt.Errorf("decode case inventory tags: %w", err)
		}
		entries = append(entries, CaseInventoryEntry{
			DetectionID:    row.DetectionID,
			Classification: Classification(row.Classification),
			Tags:           tags,
			Count:          row.Count,
		})
	}
	return entries, nil
}

func decodeTags(raw string) ([]string, error) {
	var tags []string
	if err := json.Unmarshal([]byte(raw), &tags); err != nil {
		return nil, err
	}
	if tags == nil {
		tags = []string{}
	}
	return tags, nil
}

func loadAffectedAccounts(database *gorm.DB) ([]AffectedAccount, error) {
	var rows []affectedRow
	err := database.Raw(`
		WITH scoped_actions(action, resource) AS (
			VALUES
				('case:read', 'CASE'),
				('case:write', 'CASE'),
				('case:close', 'CASE'),
				('case:merge', 'CASE'),
				('alert:read', 'ALERT')
		),
		requirements(resource, access_classification, access_tags) AS (
			-- Collapse duplicate requirements so access_allows runs once per distinct tuple.
			SELECT 'CASE', access_classification, access_tags FROM case_access_requirements
			UNION
			SELECT 'ALERT', access_classification, access_tags FROM alert_access_requirements
		),
		holders AS (
			SELECT DISTINCT users.id AS user_id, scoped_actions.action
			FROM users
			JOIN user_roles ON user_roles.user_id = users.id
			JOIN role_permissions ON role_permissions.role_name = user_roles.role_name
			JOIN scoped_actions ON scoped_actions.action = role_permissions.permission
			WHERE users.status = 'ACTIVE'
		)
		SELECT DISTINCT holders.user_id::text AS user_id, holders.action AS action
		FROM holders
		JOIN scoped_actions AS action_resources ON action_resources.action = holders.action
		JOIN requirements ON requirements.resource = action_resources.resource
		WHERE NOT access_allows(
			holders.user_id, requirements.access_tags, requirements.access_classification, holders.action
		)
		ORDER BY user_id, action`).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("load affected accounts: %w", err)
	}
	if len(rows) == 0 {
		return []AffectedAccount{}, nil
	}

	denied := make(map[string][]Action)
	order := make([]string, 0)
	for _, row := range rows {
		if _, present := denied[row.UserID]; !present {
			order = append(order, row.UserID)
		}
		denied[row.UserID] = append(denied[row.UserID], Action(row.Action))
	}

	var accounts []accountRow
	if err := database.Raw(`
		SELECT users.id::text AS id, users.display_name,
		       COALESCE(string_agg(user_roles.role_name, ',' ORDER BY user_roles.role_name), '') AS role_names
		FROM users
		LEFT JOIN user_roles ON user_roles.user_id = users.id
		WHERE users.id IN ?
		GROUP BY users.id`, order).Scan(&accounts).Error; err != nil {
		return nil, fmt.Errorf("load affected account details: %w", err)
	}
	details := make(map[string]accountRow, len(accounts))
	for _, account := range accounts {
		details[account.UserID] = account
	}

	affected := make([]AffectedAccount, 0, len(order))
	for _, userID := range order {
		account := details[userID]
		roles := []string{}
		if account.RoleNames != "" {
			roles = strings.Split(account.RoleNames, ",")
		}
		affected = append(affected, AffectedAccount{
			UserID:        userID,
			DisplayName:   account.DisplayName,
			Roles:         roles,
			DeniedActions: denied[userID],
		})
	}
	return affected, nil
}

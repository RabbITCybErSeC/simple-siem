package access

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"gorm.io/gorm"
)

const policyActivatedAuditEventName = "simple_siem.access.policy_activated"

var (
	detectionIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	detectionVersionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
)

type previewFingerprintInput struct {
	State            string
	Revision         int64
	Grants           []Grant
	Inventory        Inventory
	UnresolvedAlerts int64
	UnresolvedCases  int64
	AffectedAccounts []AffectedAccount
}

type mappingAlertCountRow struct {
	DetectionID      string `gorm:"column:detection_id"`
	DetectionVersion string `gorm:"column:detection_version"`
	Count            int64  `gorm:"column:count"`
}

type mappingCaseLinkRow struct {
	CaseID           string `gorm:"column:case_id"`
	DetectionID      string `gorm:"column:detection_id"`
	DetectionVersion string `gorm:"column:detection_version"`
}

// ActivatePolicy atomically moves the staged policy from PREVIEW to ACTIVE.
func ActivatePolicy(
	ctx context.Context, database *gorm.DB, actorUserID string, request ActivationRequest,
) (PolicyState, error) {
	actorUserID = strings.ToLower(actorUserID)
	if !audit.ValidID(actorUserID) {
		return PolicyState{}, ErrForbidden
	}
	var activated PolicyState
	err := database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		isAdmin, err := isActiveAdmin(tx, actorUserID)
		if err != nil {
			return fmt.Errorf("check activation actor: %w", err)
		}
		if !isAdmin {
			return ErrForbidden
		}
		var current policyRow
		err = tx.Raw(`
			SELECT state, revision, updated_at, updated_by::text AS updated_by,
			       activated_at, activated_by::text AS activated_by, activation_fingerprint
			FROM access_policy
			WHERE id
			FOR UPDATE`).Scan(&current).Error
		if err != nil {
			return fmt.Errorf("lock access policy: %w", err)
		}
		if current.State == "" {
			return fmt.Errorf("%w: access policy row is missing", ErrInvalidPolicy)
		}
		if current.State == PolicyStateActive {
			return ErrPolicyAlreadyActive
		}
		if current.State != PolicyStatePreview {
			return fmt.Errorf("%w: policy state %q", ErrInvalidPolicy, current.State)
		}
		if current.Revision != request.ExpectedRevision {
			return fmt.Errorf("%w: policy is at revision %d, expected %d",
				ErrRevisionConflict, current.Revision, request.ExpectedRevision)
		}
		if !request.ConfirmAccessLoss || !request.ConfirmWritersUpgraded {
			return ErrConfirmationsRequired
		}

		// Serialize with user/role writers before reading the access-loss
		// report, so a concurrent role change cannot land after confirmation.
		for _, statement := range []string{
			"LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE",
			"LOCK TABLE user_roles IN SHARE MODE",
			"LOCK TABLE roles IN SHARE MODE",
			"LOCK TABLE role_permissions IN SHARE MODE",
		} {
			if err := tx.Exec(statement).Error; err != nil {
				return fmt.Errorf("lock activation snapshot: %w", err)
			}
		}

		// Recheck after the table locks in case the actor lost ADMIN while
		// waiting for earlier writers.
		isAdmin, err = isActiveAdmin(tx, actorUserID)
		if err != nil {
			return fmt.Errorf("check activation actor: %w", err)
		}
		if !isAdmin {
			return ErrForbidden
		}

		preview, err := loadPreview(tx)
		if err != nil {
			return err
		}
		if preview.State.State != PolicyStatePreview || preview.State.Revision != request.ExpectedRevision {
			return ErrRevisionConflict
		}
		if preview.Fingerprint != request.PreviewFingerprint {
			return ErrPreviewStale
		}

		result := tx.Exec(`
			UPDATE access_policy
			SET state = 'ACTIVE',
			    revision = revision + 1,
			    updated_at = now(),
			    updated_by = ?,
			    activated_at = now(),
			    activated_by = ?,
			    activation_fingerprint = ?
			WHERE id AND state = 'PREVIEW' AND revision = ?`,
			actorUserID, actorUserID, preview.Fingerprint, request.ExpectedRevision)
		if result.Error != nil {
			return fmt.Errorf("activate access policy: %w", result.Error)
		}
		if result.RowsAffected != 1 {
			return ErrRevisionConflict
		}
		updated, err := readPolicy(tx)
		if err != nil {
			return err
		}
		activated = updated

		actorID := actorUserID
		if err := audit.Record(tx, audit.Event{
			EventName:     policyActivatedAuditEventName,
			EventCategory: "AUTHORIZATION",
			EventOutcome:  "SUCCESS",
			ActorType:     "USER",
			ActorID:       &actorID,
			TargetType:    "ACCESS_POLICY",
			TargetID:      "access_policy",
			Action:        "activate_policy",
			Changes: map[string]any{
				"revision":           updated.Revision,
				"previewRevision":    request.ExpectedRevision,
				"previewFingerprint": preview.Fingerprint,
				"affectedAccounts":   len(preview.AffectedAccounts),
				"unresolvedAlerts":   preview.UnresolvedAlerts,
				"unresolvedCases":    preview.UnresolvedCases,
			},
		}); err != nil {
			return fmt.Errorf("record access policy activation audit: %w", err)
		}
		return nil
	})
	if err != nil {
		return PolicyState{}, err
	}
	return activated, nil
}

// LoadHistoricalMappingPreview reports what explicit legacy mappings would
// cover without writing any snapshot or policy state.
func LoadHistoricalMappingPreview(
	ctx context.Context, database *gorm.DB, rules []HistoricalMappingRule,
) (HistoricalMappingPreview, error) {
	normalized, err := normalizeMappingRules(rules)
	if err != nil {
		return HistoricalMappingPreview{}, err
	}
	indexByKey := make(map[string]int, len(normalized))
	for index, rule := range normalized {
		indexByKey[mappingKey(rule.DetectionID, rule.DetectionVersion)] = index
	}

	var preview HistoricalMappingPreview
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		state, err := readPolicy(tx)
		if err != nil {
			return err
		}
		preview.Revision = state.Revision
		preview.Rules = make([]HistoricalMappingEntry, len(normalized))
		for index, rule := range normalized {
			preview.Rules[index] = HistoricalMappingEntry{
				DetectionID:      rule.DetectionID,
				DetectionVersion: rule.DetectionVersion,
				AccessTags:       rule.AccessTags,
			}
		}

		var alertCounts []mappingAlertCountRow
		if err := tx.Raw(`
			SELECT detection_id, detection_version, count(*) AS count
			FROM alerts
			WHERE access_classification <> 'CLASSIFIED'
			GROUP BY detection_id, detection_version`).Scan(&alertCounts).Error; err != nil {
			return fmt.Errorf("count unresolved alerts by detection: %w", err)
		}
		for _, row := range alertCounts {
			index, present := indexByKey[mappingKey(row.DetectionID, row.DetectionVersion)]
			if !present {
				preview.UncoveredAlerts += row.Count
				continue
			}
			preview.Rules[index].UnresolvedAlerts += row.Count
		}

		var caseLinks []mappingCaseLinkRow
		if err := tx.Raw(`
			SELECT DISTINCT case_alerts.case_id::text AS case_id,
			       alerts.detection_id, alerts.detection_version
			FROM case_alerts
			JOIN alerts ON alerts.id = case_alerts.alert_id
			JOIN case_access_requirements ON case_access_requirements.case_id = case_alerts.case_id
			WHERE case_access_requirements.access_classification <> 'CLASSIFIED'
			  AND alerts.access_classification <> 'CLASSIFIED'`).Scan(&caseLinks).Error; err != nil {
			return fmt.Errorf("read unresolved case alert links: %w", err)
		}
		caseCovered := make(map[string]bool)
		for _, row := range caseLinks {
			allCovered, seen := caseCovered[row.CaseID]
			if !seen {
				allCovered = true
			}
			index, covered := indexByKey[mappingKey(row.DetectionID, row.DetectionVersion)]
			if !covered {
				allCovered = false
			} else {
				preview.Rules[index].UnresolvedCases++
			}
			caseCovered[row.CaseID] = allCovered
		}
		for _, allCovered := range caseCovered {
			if allCovered {
				preview.ResolvableCases++
			}
		}

		var unresolvedCases int64
		if err := tx.Raw(`
			SELECT count(*)
			FROM case_access_requirements
			WHERE access_classification <> 'CLASSIFIED'`).Scan(&unresolvedCases).Error; err != nil {
			return fmt.Errorf("count unresolved cases: %w", err)
		}
		preview.RemainingUnresolvedCases = unresolvedCases - preview.ResolvableCases
		if preview.RemainingUnresolvedCases < 0 {
			preview.RemainingUnresolvedCases = 0
		}
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return HistoricalMappingPreview{}, err
	}
	return preview, nil
}

func isActiveAdmin(database *gorm.DB, userID string) (bool, error) {
	var isAdmin bool
	err := database.Raw(`
		SELECT EXISTS (
			SELECT 1
			FROM users
			JOIN user_roles ON user_roles.user_id = users.id
			WHERE users.id = ? AND users.status = 'ACTIVE' AND user_roles.role_name = 'ADMIN'
		)`, userID).Scan(&isAdmin).Error
	return isAdmin, err
}

func normalizeMappingRules(rules []HistoricalMappingRule) ([]HistoricalMappingRule, error) {
	normalized := make([]HistoricalMappingRule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if !detectionIDPattern.MatchString(rule.DetectionID) ||
			!detectionVersionPattern.MatchString(rule.DetectionVersion) {
			return nil, fmt.Errorf("%w: detection %q version %q",
				ErrInvalidMapping, rule.DetectionID, rule.DetectionVersion)
		}
		key := mappingKey(rule.DetectionID, rule.DetectionVersion)
		if _, present := seen[key]; present {
			return nil, fmt.Errorf("%w: duplicate detection %s version %s",
				ErrInvalidMapping, rule.DetectionID, rule.DetectionVersion)
		}
		seen[key] = struct{}{}
		if len(rule.AccessTags) == 0 {
			return nil, fmt.Errorf("%w: mapping tags are required", ErrInvalidTag)
		}
		tags, err := NormalizeTags(rule.AccessTags)
		if err != nil {
			return nil, err
		}
		normalized = append(normalized, HistoricalMappingRule{
			DetectionID:      rule.DetectionID,
			DetectionVersion: rule.DetectionVersion,
			AccessTags:       tags,
		})
	}
	slices.SortFunc(normalized, func(left, right HistoricalMappingRule) int {
		if order := strings.Compare(left.DetectionID, right.DetectionID); order != 0 {
			return order
		}
		return strings.Compare(left.DetectionVersion, right.DetectionVersion)
	})
	return normalized, nil
}

func mappingKey(detectionID, detectionVersion string) string {
	return detectionID + "\x00" + detectionVersion
}

func fingerprintPreview(preview Preview) string {
	input := previewFingerprintInput{
		State:            preview.State.State,
		Revision:         preview.State.Revision,
		Grants:           preview.Grants,
		Inventory:        preview.Inventory,
		UnresolvedAlerts: preview.UnresolvedAlerts,
		UnresolvedCases:  preview.UnresolvedCases,
		AffectedAccounts: preview.AffectedAccounts,
	}
	encoded, _ := json.Marshal(input)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

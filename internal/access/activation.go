package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"gorm.io/gorm"
)

const policyActivatedAuditEventName = "simple_siem.access.policy_activated"

type previewFingerprintInput struct {
	State            string
	Revision         int64
	Grants           []Grant
	Inventory        Inventory
	UnresolvedAlerts int64
	UnresolvedCases  int64
	AffectedAccounts []AffectedAccount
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
			return fmt.Errorf("%w: %v", ErrPolicyAuditUnavailable, err)
		}
		return nil
	})
	if err != nil {
		return PolicyState{}, err
	}
	return activated, nil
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

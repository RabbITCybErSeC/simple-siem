package access

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"gorm.io/gorm"
)

const recoveryAuditEventName = "simple_siem.access.recovery_read"

type recoveredCaseRow struct {
	ID                   string     `gorm:"column:id"`
	CaseNumber           int64      `gorm:"column:case_number"`
	Title                string     `gorm:"column:title"`
	Status               string     `gorm:"column:status"`
	Severity             string     `gorm:"column:severity"`
	Outcome              *string    `gorm:"column:outcome"`
	ClosureReason        *string    `gorm:"column:closure_reason"`
	FirstEventAt         time.Time  `gorm:"column:first_event_at"`
	LastEventAt          time.Time  `gorm:"column:last_event_at"`
	CreatedAt            time.Time  `gorm:"column:created_at"`
	LastActivityAt       time.Time  `gorm:"column:last_activity_at"`
	ClosedAt             *time.Time `gorm:"column:closed_at"`
	Version              int        `gorm:"column:version"`
	AccessClassification string     `gorm:"column:access_classification"`
	AccessTags           string     `gorm:"column:access_tags"`
}

type recoveredAlertRow struct {
	ID                   string    `gorm:"column:id"`
	Title                string    `gorm:"column:title"`
	Severity             string    `gorm:"column:severity"`
	Status               string    `gorm:"column:status"`
	DetectionID          string    `gorm:"column:detection_id"`
	DetectionVersion     string    `gorm:"column:detection_version"`
	EvidenceCount        int       `gorm:"column:evidence_count"`
	OccurrenceCount      int       `gorm:"column:occurrence_count"`
	FirstEventAt         time.Time `gorm:"column:first_event_at"`
	LastEventAt          time.Time `gorm:"column:last_event_at"`
	CreatedAt            time.Time `gorm:"column:created_at"`
	AccessClassification string    `gorm:"column:access_classification"`
	AccessTags           string    `gorm:"column:access_tags"`
}

// RecoverCase performs one audited, bounded, read-only recovery read of a case.
func RecoverCase(
	ctx context.Context, database *gorm.DB, actor RecoveryActor, identifier, reason string,
) (RecoveryRead, error) {
	return recoverResource(ctx, database, actor, ResourceCase, identifier, reason)
}

// RecoverAlert performs one audited, bounded, read-only recovery read of an alert.
func RecoverAlert(
	ctx context.Context, database *gorm.DB, actor RecoveryActor, alertID, reason string,
) (RecoveryRead, error) {
	return recoverResource(ctx, database, actor, ResourceAlert, alertID, reason)
}

func recoverResource(
	ctx context.Context, database *gorm.DB, actor RecoveryActor,
	resourceType, identifier, reason string,
) (RecoveryRead, error) {
	normalizedReason, err := normalizeRecoveryReason(reason)
	if err != nil {
		return RecoveryRead{}, err
	}
	actor.UserID = strings.ToLower(actor.UserID)
	if !audit.ValidID(actor.UserID) {
		return RecoveryRead{}, ErrForbidden
	}

	var read RecoveryRead
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var isAdmin bool
		err := tx.Raw(`
			SELECT EXISTS (
				SELECT 1
				FROM users
				JOIN user_roles ON user_roles.user_id = users.id
				WHERE users.id = ? AND users.status = 'ACTIVE' AND user_roles.role_name = 'ADMIN'
			)`, actor.UserID).Scan(&isAdmin).Error
		if err != nil {
			return fmt.Errorf("check recovery actor: %w", err)
		}
		if !isAdmin {
			return ErrForbidden
		}

		switch resourceType {
		case ResourceCase:
			loaded, err := loadRecoveredCase(tx, identifier)
			if err != nil {
				return err
			}
			read = RecoveryRead{ResourceType: ResourceCase, Case: loaded}
			identifier = loaded.ID
		case ResourceAlert:
			loaded, err := loadRecoveredAlert(tx, strings.ToLower(identifier))
			if err != nil {
				return err
			}
			read = RecoveryRead{ResourceType: ResourceAlert, Alert: loaded}
			identifier = loaded.ID
		default:
			return ErrRecoveryNotFound
		}

		actorID := actor.UserID
		event := audit.Event{
			EventName:     recoveryAuditEventName,
			EventCategory: "AUTHORIZATION",
			EventOutcome:  "SUCCESS",
			ActorType:     "USER",
			ActorID:       &actorID,
			RequestID:     actor.RequestID,
			SourceIP:      actor.SourceIP,
			TargetType:    resourceType,
			TargetID:      identifier,
			Action:        "recover_read",
			Changes: map[string]any{
				"reason":       normalizedReason,
				"resourceType": resourceType,
			},
		}
		if actor.SessionID != "" {
			sessionID := strings.ToLower(actor.SessionID)
			if audit.ValidID(sessionID) {
				event.ActorSessionID = &sessionID
			}
		}
		if err := audit.Record(tx, event); err != nil {
			return fmt.Errorf("%w: %v", ErrRecoveryAuditUnavailable, err)
		}
		return nil
	})
	if err != nil {
		return RecoveryRead{}, err
	}
	return read, nil
}

func normalizeRecoveryReason(reason string) (string, error) {
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" || !utf8.ValidString(trimmed) ||
		utf8.RuneCountInString(trimmed) > MaxRecoveryReasonRunes {
		return "", ErrInvalidRecoveryReason
	}
	if strings.ContainsFunc(trimmed, unicode.IsControl) {
		return "", ErrInvalidRecoveryReason
	}
	return trimmed, nil
}

func loadRecoveredCase(database *gorm.DB, identifier string) (*RecoveredCase, error) {
	var row recoveredCaseRow
	var err error
	if paging.AllDigits(identifier) {
		caseNumber, parseErr := strconv.ParseInt(identifier, 10, 64)
		if parseErr != nil {
			return nil, ErrRecoveryNotFound
		}
		err = database.Raw(`
			SELECT cases.id::text AS id, cases.case_number, cases.title, cases.status,
			       cases.severity, cases.outcome, cases.closure_reason,
			       cases.first_event_at, cases.last_event_at, cases.created_at,
			       cases.last_activity_at, cases.closed_at, cases.version,
			       case_access_requirements.access_classification,
			       case_access_requirements.access_tags::text AS access_tags
			FROM cases
			JOIN case_access_requirements ON case_access_requirements.case_id = cases.id
			WHERE cases.case_number = ?`, caseNumber).Scan(&row).Error
	} else {
		normalized := strings.ToLower(identifier)
		if !audit.ValidID(normalized) {
			return nil, ErrRecoveryNotFound
		}
		err = database.Raw(`
			SELECT cases.id::text AS id, cases.case_number, cases.title, cases.status,
			       cases.severity, cases.outcome, cases.closure_reason,
			       cases.first_event_at, cases.last_event_at, cases.created_at,
			       cases.last_activity_at, cases.closed_at, cases.version,
			       case_access_requirements.access_classification,
			       case_access_requirements.access_tags::text AS access_tags
			FROM cases
			JOIN case_access_requirements ON case_access_requirements.case_id = cases.id
			WHERE cases.id = ?`, normalized).Scan(&row).Error
	}
	if err != nil {
		return nil, fmt.Errorf("load recovery case: %w", err)
	}
	if row.ID == "" {
		return nil, ErrRecoveryNotFound
	}
	tags, err := decodeTags(row.AccessTags)
	if err != nil {
		return nil, fmt.Errorf("decode recovery case tags: %w", err)
	}
	var closedAt *time.Time
	if row.ClosedAt != nil {
		utc := row.ClosedAt.UTC()
		closedAt = &utc
	}
	return &RecoveredCase{
		ID:                   row.ID,
		CaseNumber:           row.CaseNumber,
		Title:                row.Title,
		Status:               row.Status,
		Severity:             row.Severity,
		Outcome:              row.Outcome,
		ClosureReason:        row.ClosureReason,
		FirstEventAt:         row.FirstEventAt.UTC(),
		LastEventAt:          row.LastEventAt.UTC(),
		CreatedAt:            row.CreatedAt.UTC(),
		LastActivityAt:       row.LastActivityAt.UTC(),
		ClosedAt:             closedAt,
		Version:              row.Version,
		AccessClassification: row.AccessClassification,
		AccessTags:           tags,
	}, nil
}

func loadRecoveredAlert(database *gorm.DB, alertID string) (*RecoveredAlert, error) {
	if !audit.ValidID(alertID) {
		return nil, ErrRecoveryNotFound
	}
	var row recoveredAlertRow
	err := database.Raw(`
		SELECT alerts.id::text AS id, alerts.summary AS title, alerts.severity, alerts.status,
		       alerts.detection_id, alerts.detection_version, alerts.evidence_count,
		       alerts.occurrence_count, alerts.first_event_at, alerts.last_event_at,
		       alerts.created_at,
		       alert_access_requirements.access_classification,
		       alert_access_requirements.access_tags::text AS access_tags
		FROM alerts
		JOIN alert_access_requirements ON alert_access_requirements.alert_id = alerts.id
		WHERE alerts.id = ?`, alertID).Scan(&row).Error
	if err != nil {
		return nil, fmt.Errorf("load recovery alert: %w", err)
	}
	if row.ID == "" {
		return nil, ErrRecoveryNotFound
	}
	tags, err := decodeTags(row.AccessTags)
	if err != nil {
		return nil, fmt.Errorf("decode recovery alert tags: %w", err)
	}
	return &RecoveredAlert{
		ID:                   row.ID,
		Title:                row.Title,
		Severity:             row.Severity,
		Status:               row.Status,
		DetectionID:          row.DetectionID,
		DetectionVersion:     row.DetectionVersion,
		EvidenceCount:        row.EvidenceCount,
		OccurrenceCount:      row.OccurrenceCount,
		FirstEventAt:         row.FirstEventAt.UTC(),
		LastEventAt:          row.LastEventAt.UTC(),
		CreatedAt:            row.CreatedAt.UTC(),
		AccessClassification: row.AccessClassification,
		AccessTags:           tags,
	}, nil
}

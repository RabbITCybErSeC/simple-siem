package detection

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/outbox"
	"gorm.io/gorm"
)

const (
	runtimeEnabled  = string(alerts.RuntimeStatusEnabled)
	runtimeShadow   = string(alerts.RuntimeStatusShadow)
	runtimeDisabled = "DISABLED"

	maxModeReasonRunes = 500
	changeLockPrefix   = "detection-runtime:"
	resumeNow          = "NOW"
	resumeLastWindow   = "LAST_WINDOW"
)

var (
	ErrInvalidReason      = errors.New("invalid reason")
	ErrInvalidMode        = errors.New("invalid mode")
	ErrInvalidResumeFrom  = errors.New("invalid resumeFrom")
	ErrModeUnchanged      = errors.New("mode is unchanged")
	ErrVersionConflict    = errors.New("the detection was changed by someone else")
	ErrInvalidHistoryPage = errors.New("page is out of range")
)

// ChangeMode changes a detection's runtime mode with a reason and an audit
// record in one transaction. A failed audit or outbox write rolls the runtime
// change back.
func ChangeMode(ctx context.Context, database *gorm.DB, manifest config.DetectionManifest,
	change ModeChange, event audit.Event) (RuntimeState, error) {
	if change.Target != runtimeEnabled && change.Target != runtimeShadow && change.Target != runtimeDisabled {
		return RuntimeState{}, fmt.Errorf("%w: %q", ErrInvalidMode, change.Target)
	}
	reason, err := normalizeModeReason(change.Reason)
	if err != nil {
		return RuntimeState{}, err
	}
	resumeFrom := change.ResumeFrom
	if resumeFrom == "" {
		resumeFrom = resumeNow
	}
	if resumeFrom != resumeNow && resumeFrom != resumeLastWindow {
		return RuntimeState{}, fmt.Errorf("%w: %q", ErrInvalidResumeFrom, change.ResumeFrom)
	}

	var state RuntimeState
	err = database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		err := transaction.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))",
			changeLockPrefix+manifest.ID).Error
		if err != nil {
			return fmt.Errorf("lock detection %q runtime: %w", manifest.ID, err)
		}
		var changedAt time.Time
		if err := transaction.Raw("SELECT clock_timestamp()").Scan(&changedAt).Error; err != nil {
			return fmt.Errorf("read the database clock: %w", err)
		}
		var existing RuntimeState
		err = transaction.Raw(`
			SELECT detection_id, status, reason, changed_by::text AS changed_by,
			       changed_at, skip_before, version
			FROM detection_runtime
			WHERE detection_id = ?`, manifest.ID).Scan(&existing).Error
		if err != nil {
			return fmt.Errorf("read detection %q runtime: %w", manifest.ID, err)
		}
		current := existing
		if current.DetectionID == "" {
			current = RuntimeState{DetectionID: manifest.ID, Status: manifest.InitialStatus, Version: 0}
		}
		if change.Version != current.Version {
			return ErrVersionConflict
		}
		if current.Status == change.Target {
			return ErrModeUnchanged
		}

		previousActive := current.Status == runtimeEnabled || current.Status == runtimeShadow
		targetActive := change.Target == runtimeEnabled || change.Target == runtimeShadow
		var skipBefore *time.Time
		switch {
		case !targetActive:
			skipBefore = nil
		case !previousActive && resumeFrom == resumeNow && manifest.Window.Every > 0:
			boundary := changedAt.UTC().Truncate(time.Duration(manifest.Window.Every))
			skipBefore = &boundary
		case previousActive:
			skipBefore = current.SkipBefore
		}

		nextVersion := current.Version + 1
		var changedByText *string
		var changedBy any
		if change.ActorID != "" {
			changedByText = &change.ActorID
			changedBy = change.ActorID
		}
		if existing.DetectionID == "" {
			err = transaction.Exec(`
				INSERT INTO detection_runtime
					(detection_id, status, reason, changed_by, changed_at, skip_before, version)
				VALUES (?, ?, ?, ?, ?, ?, ?)`,
				manifest.ID, change.Target, reason, changedBy, changedAt, skipBefore, nextVersion).Error
		} else {
			err = transaction.Exec(`
				UPDATE detection_runtime
				SET status = ?, reason = ?, changed_by = ?, changed_at = ?, skip_before = ?,
				    version = ?
				WHERE detection_id = ?`,
				change.Target, reason, changedBy, changedAt, skipBefore, nextVersion, manifest.ID).Error
		}
		if err != nil {
			return fmt.Errorf("update detection %q runtime: %w", manifest.ID, err)
		}
		state = RuntimeState{
			DetectionID: manifest.ID,
			Status:      change.Target,
			Reason:      &reason,
			ChangedBy:   changedByText,
			ChangedAt:   &changedAt,
			SkipBefore:  skipBefore,
			Version:     nextVersion,
		}

		event.EventName = "simple_siem.detection.status_changed"
		event.EventCategory = "DETECTION"
		event.EventOutcome = "SUCCESS"
		event.TargetType = "DETECTION"
		event.TargetID = manifest.ID
		event.Action = "update"
		event.Changes = map[string]any{
			"from":       current.Status,
			"to":         change.Target,
			"reason":     reason,
			"resumeFrom": resumeFrom,
			"version":    nextVersion,
		}
		if err := audit.Record(transaction, event); err != nil {
			return fmt.Errorf("record detection %q status audit: %w", manifest.ID, err)
		}
		actorID := "detection-engine"
		actorType := outbox.ActorSystem
		if change.ActorID != "" {
			actorID = change.ActorID
			actorType = outbox.ActorUser
		}
		err = outbox.Record(transaction, outbox.Event{
			Type:      outbox.TypeDetectionStatusChanged,
			Version:   1,
			Actor:     outbox.Actor{Type: actorType, ID: actorID},
			SubjectID: manifest.ID,
			Payload: map[string]any{
				"detectionId": manifest.ID,
				"from":        current.Status,
				"to":          change.Target,
				"reason":      reason,
				"resumeFrom":  resumeFrom,
			},
		})
		if err != nil {
			return fmt.Errorf("record detection %q status event: %w", manifest.ID, err)
		}
		return nil
	})
	if err != nil {
		return RuntimeState{}, err
	}
	return state, nil
}

func normalizeModeReason(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: reason is required", ErrInvalidReason)
	}
	if containsControlRune(trimmed) {
		return "", fmt.Errorf("%w: remove control characters from the reason", ErrInvalidReason)
	}
	if len([]rune(trimmed)) > maxModeReasonRunes {
		return "", fmt.Errorf("%w: reason must be at most %d characters", ErrInvalidReason, maxModeReasonRunes)
	}
	return trimmed, nil
}

func containsControlRune(value string) bool {
	return strings.ContainsFunc(value, func(character rune) bool {
		return unicode.IsControl(character) && character != '\n' && character != '\t'
	})
}

// RunHistory returns one bounded page of runs, newest first, and the total.
func RunHistory(ctx context.Context, database *gorm.DB, detectionID string,
	page, pageSize int) ([]RunRecord, int64, error) {
	if page < 1 || page > audit.MaxPage {
		return nil, 0, ErrInvalidHistoryPage
	}
	if pageSize < 1 {
		return nil, 0, errors.New("run history page size must be at least 1")
	}
	database = database.WithContext(ctx)
	var total int64
	if err := database.Raw(
		"SELECT count(*) FROM detection_runs WHERE detection_id = ?", detectionID,
	).Scan(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count runs of detection %q: %w", detectionID, err)
	}
	var rows []RunRecord
	offset := (page - 1) * pageSize
	err := database.Raw(`
		SELECT id::text AS id, status, mode, trigger, window_start, window_end, revision,
		       rows_read, proposals, alerts_created, alerts_merged, proposals_deduplicated,
		       greatest(0, (extract(epoch FROM finished_at - started_at) * 1000)::bigint) AS duration_ms,
		       started_at, finished_at, error
		FROM detection_runs
		WHERE detection_id = ?
		ORDER BY started_at DESC, id DESC
		LIMIT ? OFFSET ?`, detectionID, pageSize, offset).Scan(&rows).Error
	if err != nil {
		return nil, 0, fmt.Errorf("list runs of detection %q: %w", detectionID, err)
	}
	if rows == nil {
		rows = []RunRecord{}
	}
	return rows, total, nil
}

// Running reports which of the given detections have a live run on any replica.
func (runner *Runner) Running(ctx context.Context, detectionIDs []string) (map[string]bool, error) {
	running := make(map[string]bool, len(detectionIDs))
	if runner == nil || runner.Database == nil || len(detectionIDs) == 0 {
		return running, nil
	}
	array, arguments := database.TextArray(detectionIDs)
	var activeIDs []string
	err := runner.Database.WithContext(ctx).Raw(`
		SELECT DISTINCT detection_id
		FROM detection_run_activity
		WHERE detection_id = ANY(`+array+`) AND lease_expires_at > now()`, arguments...).
		Scan(&activeIDs).Error
	if err != nil {
		return nil, fmt.Errorf("read active detection runs: %w", err)
	}
	for _, detectionID := range activeIDs {
		running[detectionID] = true
	}
	return running, nil
}

// RuntimeStates returns every detection's runtime row, falling back to the
// manifest initialStatus without one.
func RuntimeStates(ctx context.Context, db *gorm.DB, registry Registry) (map[string]RuntimeState, error) {
	ids := slices.Sorted(maps.Keys(registry.Manifests))
	states := make(map[string]RuntimeState, len(ids))
	for _, id := range ids {
		states[id] = RuntimeState{
			DetectionID: id,
			Status:      registry.Manifests[id].InitialStatus,
		}
	}
	if len(ids) == 0 {
		return states, nil
	}
	array, arguments := database.TextArray(ids)
	var rows []RuntimeState
	err := db.WithContext(ctx).Raw(`
		SELECT detection_id, status, reason, changed_by::text AS changed_by,
		       changed_at, skip_before, version
		FROM detection_runtime
		WHERE detection_id = ANY(`+array+`)`, arguments...).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("read detection runtime states: %w", err)
	}
	for _, row := range rows {
		states[row.DetectionID] = row
	}
	return states, nil
}

// PruneExpiredActivity removes activity rows whose lease expired after a crash.
func PruneExpiredActivity(ctx context.Context, database *gorm.DB) (int64, error) {
	result := database.WithContext(ctx).Exec(
		"DELETE FROM detection_run_activity WHERE lease_expires_at <= now()")
	if result.Error != nil {
		return 0, fmt.Errorf("prune expired detection activity: %w", result.Error)
	}
	return result.RowsAffected, nil
}

// beginActivity records a live run on its own connection so other replicas
// can see it while the run transaction is still open. The lease covers the
// whole run transaction, so a crashed replica's row expires on its own.
func (runner *Runner) beginActivity(ctx context.Context, manifest config.DetectionManifest,
	trigger Trigger, windowStart, windowEnd time.Time) (string, error) {
	leaseSeconds := int64((2*RunBound(manifest) + time.Second - 1) / time.Second)
	var activityID string
	err := runner.Database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		if err := transaction.Exec(
			"DELETE FROM detection_run_activity WHERE lease_expires_at <= now()").Error; err != nil {
			return fmt.Errorf("prune expired detection activity: %w", err)
		}
		err := transaction.Raw(`
			INSERT INTO detection_run_activity
				(detection_id, window_start, window_end, trigger, lease_expires_at)
			VALUES (?, ?, ?, ?, now() + make_interval(secs => ?))
			RETURNING id::text`,
			manifest.ID, windowStart, windowEnd, string(trigger), leaseSeconds).Scan(&activityID).Error
		if err != nil {
			return fmt.Errorf("record detection activity: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return activityID, nil
}

func (runner *Runner) clearActivity(activityID string) {
	if activityID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), persistenceTimeout)
	defer cancel()
	err := runner.Database.WithContext(ctx).Exec(
		"DELETE FROM detection_run_activity WHERE id = ?", activityID).Error
	if err != nil {
		logger := runner.Logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("clear detection activity", "activity", activityID, "error", err)
	}
}

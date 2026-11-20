package scheduler

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"gorm.io/gorm"
)

// shortcut: fixed defaults from docs/operations.md; the Phase 8 config registry makes them configurable.
const (
	proposalRetention         = 30 * 24 * time.Hour
	runRetention              = 90 * 24 * time.Hour
	maintenanceCompletedEvent = "simple_siem.maintenance.completed"

	rowsDeletedEvent    = "simple_siem.maintenance.rows_deleted"
	datasetExpiredEvent = "simple_siem.maintenance.dataset_expired"

	proposalTable     = "detection_proposals"
	detectionRunTable = "detection_runs"
	pipelineRunTable  = "pipeline_runs"
)

// Batch sizes are variables so tests can lower them.
// shortcut: fixed defaults until the Phase 8 config registry makes them configurable.
var (
	deleteBatchRows       = 10000
	detectionRunBatchRows = 1000
)

// errMaintenanceStopped ends maintenance between batches when the loop stops.
var errMaintenanceStopped = errors.New("maintenance stopped")

// maintenanceDue reports whether daily maintenance should run now.
func (loop *Loop) maintenanceDue(ctx context.Context) (bool, error) {
	var due bool
	err := loop.dependencies.Database.WithContext(ctx).Raw(`
		SELECT NOT EXISTS (
			SELECT 1 FROM audit_events
			WHERE event_name = ?
			  AND created_at > now() - interval '24 hours'
		)`, maintenanceCompletedEvent).Scan(&due).Error
	if err != nil {
		return false, fmt.Errorf("scheduler: read the last maintenance completion: %w", err)
	}
	return due, nil
}

// maintain runs the daily maintenance steps. A failed step does not stop the
// others, and the completed event is written only when every step succeeded.
func (loop *Loop) maintain(ctx context.Context) error {
	var now time.Time
	if err := loop.dependencies.Database.WithContext(ctx).Raw("SELECT now()").Scan(&now).Error; err != nil {
		return fmt.Errorf("scheduler: read the database clock: %w", err)
	}
	totals := maintenanceTotals{datasets: make(map[string]dataset.ExpireResult)}

	steps := []struct {
		name string
		run  func() error
	}{
		{"expire datasets", func() error {
			return loop.expireDatasets(ctx, now, &totals)
		}},
		{"delete proposals", func() error {
			deleted, err := loop.deleteExpiredRows(ctx, proposalTable,
				"created_at < ? AND detection_run_id IN (SELECT id FROM detection_runs WHERE mode = 'SHADOW')",
				now.Add(-proposalRetention), deleteBatchRows)
			totals.proposals += deleted
			return err
		}},
		{"delete detection runs", func() error {
			runs, proposals, err := loop.deleteExpiredDetectionRuns(ctx, now.Add(-runRetention))
			totals.detectionRuns += runs
			totals.proposals += proposals
			return err
		}},
		{"delete pipeline runs", func() error {
			deleted, err := loop.deleteExpiredRows(ctx, pipelineRunTable,
				"started_at < ? AND status <> 'RUNNING'", now.Add(-runRetention), deleteBatchRows)
			totals.pipelineRuns += deleted
			return err
		}},
	}

	var problems []error
	for _, step := range steps {
		if err := step.run(); err != nil {
			loop.logger().Error("maintenance step", "step", step.name, "error", err)
			problems = append(problems, fmt.Errorf("%s: %w", step.name, err))
		}
	}
	if len(problems) > 0 {
		return errors.Join(problems...)
	}
	return loop.recordMaintenanceCompleted(ctx, totals)
}

// expireDatasets expires every dataset written by a configured pipeline.
func (loop *Loop) expireDatasets(ctx context.Context, now time.Time, totals *maintenanceTotals) error {
	var problems []error
	for _, datasetName := range configuredDatasets(loop.dependencies.Files) {
		if err := loop.expireDataset(ctx, datasetName, now, totals); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

// expireDataset calls Expire until quarantine deletions drop below one batch.
// Each call that changed something is audited in the same transaction.
func (loop *Loop) expireDataset(ctx context.Context, datasetName string, now time.Time,
	totals *maintenanceTotals) error {
	database := loop.dependencies.Database.WithContext(ctx)
	for {
		if loop.stopContext.Err() != nil {
			return errMaintenanceStopped
		}
		var result dataset.ExpireResult
		err := database.Transaction(func(transaction *gorm.DB) error {
			var err error
			result, err = loop.dependencies.Store.Expire(ctx, transaction, datasetName, now)
			if err != nil || (result.PartitionsDropped == 0 && result.QuarantineRowsDeleted == 0) {
				return err
			}
			return audit.Record(transaction, audit.Event{
				EventName:     datasetExpiredEvent,
				EventCategory: "MAINTENANCE",
				EventOutcome:  "SUCCESS",
				ActorType:     "SYSTEM",
				TargetType:    "DATASET",
				TargetID:      datasetName,
				Action:        "delete",
				Changes: map[string]any{
					"partitionsDropped":     result.PartitionsDropped,
					"quarantineRowsDeleted": result.QuarantineRowsDeleted,
					"olderThan":             result.Cutoff.UTC().Format(time.RFC3339),
				},
			})
		})
		if errors.Is(err, dataset.ErrUnknownDataset) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("expire dataset %q: %w", datasetName, err)
		}
		if result.PartitionsDropped > 0 || result.QuarantineRowsDeleted > 0 {
			totals.addDataset(datasetName, result)
		}
		if result.QuarantineRowsDeleted < int64(dataset.ExpireBatchRows) {
			return nil
		}
	}
}

// deleteExpiredRows deletes one table's expired rows in bounded batches and
// returns how many rows it deleted. Each batch is audited in its transaction.
func (loop *Loop) deleteExpiredRows(ctx context.Context, tableName, condition string,
	cutoff time.Time, batchSize int) (int64, error) {
	statement := fmt.Sprintf(
		"DELETE FROM %s WHERE id IN (SELECT id FROM %s WHERE %s ORDER BY id LIMIT ?)",
		tableName, tableName, condition)
	database := loop.dependencies.Database.WithContext(ctx)
	var total int64
	for {
		if loop.stopContext.Err() != nil {
			return total, errMaintenanceStopped
		}
		var deleted int64
		err := database.Transaction(func(transaction *gorm.DB) error {
			result := transaction.Exec(statement, cutoff, batchSize)
			if result.Error != nil {
				return result.Error
			}
			deleted = result.RowsAffected
			if deleted == 0 {
				return nil
			}
			return audit.Record(transaction, rowsDeletedAuditEvent(tableName, cutoff, deleted, nil))
		})
		if err != nil {
			return total, fmt.Errorf("delete from %s: %w", tableName, err)
		}
		total += deleted
		if deleted < int64(batchSize) {
			return total, nil
		}
	}
}

// deleteExpiredDetectionRuns deletes old runs that no alert occurrence
// references, together with their proposals, and reports both counts.
func (loop *Loop) deleteExpiredDetectionRuns(ctx context.Context, cutoff time.Time) (int64, int64, error) {
	database := loop.dependencies.Database.WithContext(ctx)
	var totalRuns, totalProposals int64
	for {
		if loop.stopContext.Err() != nil {
			return totalRuns, totalProposals, errMaintenanceStopped
		}
		var deletedRuns, deletedProposals int64
		err := database.Transaction(func(transaction *gorm.DB) error {
			var runIDs []string
			err := transaction.Raw(`
				SELECT id::text FROM detection_runs
				WHERE finished_at < ?
				  AND NOT EXISTS (
					SELECT 1 FROM alert_occurrences
					WHERE alert_occurrences.detection_run_id = detection_runs.id
				  )
				ORDER BY id
				LIMIT ?`, cutoff, detectionRunBatchRows).Scan(&runIDs).Error
			if err != nil {
				return err
			}
			if len(runIDs) == 0 {
				return nil
			}
			proposals := transaction.Exec(
				"DELETE FROM detection_proposals WHERE detection_run_id IN ?", runIDs)
			if proposals.Error != nil {
				return proposals.Error
			}
			runs := transaction.Exec("DELETE FROM detection_runs WHERE id IN ?", runIDs)
			if runs.Error != nil {
				return runs.Error
			}
			deletedRuns = runs.RowsAffected
			deletedProposals = proposals.RowsAffected
			if deletedRuns == 0 {
				return nil
			}
			return audit.Record(transaction, rowsDeletedAuditEvent(detectionRunTable, cutoff,
				deletedRuns, map[string]any{"proposalsDeleted": deletedProposals}))
		})
		if err != nil {
			return totalRuns, totalProposals, fmt.Errorf("delete from %s: %w", detectionRunTable, err)
		}
		totalRuns += deletedRuns
		totalProposals += deletedProposals
		if deletedRuns < int64(detectionRunBatchRows) {
			return totalRuns, totalProposals, nil
		}
	}
}

// recordMaintenanceCompleted marks the day done with the deleted totals.
func (loop *Loop) recordMaintenanceCompleted(ctx context.Context, totals maintenanceTotals) error {
	err := loop.dependencies.Database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		return audit.Record(transaction, audit.Event{
			EventName:     maintenanceCompletedEvent,
			EventCategory: "MAINTENANCE",
			EventOutcome:  "SUCCESS",
			ActorType:     "SYSTEM",
			TargetType:    "MAINTENANCE",
			TargetID:      "daily",
			Action:        "complete",
			Changes:       totals.changes(),
		})
	})
	if err != nil {
		return fmt.Errorf("record maintenance completion: %w", err)
	}
	return nil
}

// maintenanceTotals accumulates what one maintenance run deleted.
type maintenanceTotals struct {
	proposals     int64
	detectionRuns int64
	pipelineRuns  int64
	datasets      map[string]dataset.ExpireResult
}

// addDataset adds one Expire call's removals to the totals.
func (totals *maintenanceTotals) addDataset(name string, result dataset.ExpireResult) {
	previous := totals.datasets[name]
	previous.PartitionsDropped += result.PartitionsDropped
	previous.QuarantineRowsDeleted += result.QuarantineRowsDeleted
	totals.datasets[name] = previous
}

// changes renders the totals for the completed event.
func (totals maintenanceTotals) changes() map[string]any {
	datasets := make(map[string]any, len(totals.datasets))
	for name, result := range totals.datasets {
		datasets[name] = map[string]any{
			"partitionsDropped":     result.PartitionsDropped,
			"quarantineRowsDeleted": result.QuarantineRowsDeleted,
		}
	}
	return map[string]any{
		"tables": map[string]any{
			proposalTable:     totals.proposals,
			detectionRunTable: totals.detectionRuns,
			pipelineRunTable:  totals.pipelineRuns,
		},
		"datasets": datasets,
	}
}

// rowsDeletedAuditEvent is the event of one maintenance batch. extra carries
// the counts of statements that belong to the same batch.
func rowsDeletedAuditEvent(tableName string, cutoff time.Time, rows int64, extra map[string]any) audit.Event {
	changes := map[string]any{
		"rowCount":  rows,
		"olderThan": cutoff.UTC().Format(time.RFC3339),
	}
	for key, value := range extra {
		changes[key] = value
	}
	return audit.Event{
		EventName:     rowsDeletedEvent,
		EventCategory: "MAINTENANCE",
		EventOutcome:  "SUCCESS",
		ActorType:     "SYSTEM",
		TargetType:    "TABLE",
		TargetID:      tableName,
		Action:        "delete",
		Changes:       changes,
	}
}

// configuredDatasets returns the sorted output datasets of the configured
// pipelines. Without a config directory there are none.
func configuredDatasets(files config.Files) []string {
	names := make(map[string]struct{})
	for _, configured := range files.Pipelines {
		for name := range configured.Outputs {
			names[name] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

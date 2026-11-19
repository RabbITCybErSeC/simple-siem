package pipeline

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"gorm.io/gorm"
)

// NewManualRuns returns the manual-run supervisor of one process.
func NewManualRuns(runner *Runner) *ManualRuns {
	runContext, cancel := context.WithCancelCause(context.Background())
	return &ManualRuns{Runner: runner, runContext: runContext, cancel: cancel}
}

// Start validates the window, takes the pipeline lock, reserves a run id,
// starts the run in the background, and returns the id. beforeRun runs after
// the lock and id are held, before the goroutine starts; an error releases
// the lock and starts nothing.
func (manualRuns *ManualRuns) Start(ctx context.Context, pipelineID string, window Window,
	beforeRun func(runID string) error) (string, error) {
	manualRuns.mutex.Lock()
	switch {
	case manualRuns.shutdown:
		manualRuns.mutex.Unlock()
		return "", ErrServerShutdown
	case manualRuns.running >= maxManualRuns:
		manualRuns.mutex.Unlock()
		return "", ErrRunInProgress
	default:
		manualRuns.running++
	}
	manualRuns.mutex.Unlock()
	started := false
	defer func() {
		if !started {
			manualRuns.releaseSlot()
		}
	}()

	runner := manualRuns.Runner
	pipeline, found := runner.pipeline(pipelineID)
	if !found {
		return "", fmt.Errorf("%w %q", ErrUnknownPipeline, pipelineID)
	}
	var now time.Time
	var runID string
	err := runner.Database.WithContext(ctx).Raw("SELECT now(), uuidv7()::text").Row().Scan(&now, &runID)
	if err != nil {
		return "", fmt.Errorf("pipeline %q: read the database clock and reserve a run id: %w", pipelineID, err)
	}
	shape, _ := phaseOneShape(pipeline)
	retention, _ := outputDurations(runner.Files, shape.Output)
	if err := validateManualWindow(window, pipeline.Schedule.MaxCatchUp, retention, now); err != nil {
		return "", err
	}

	connection, acquired, err := runner.acquireLock(ctx, advisoryLockStatement, pipelineID)
	if err != nil {
		return "", fmt.Errorf("pipeline %q: %w", pipelineID, err)
	}
	if !acquired {
		_ = connection.Close()
		return "", ErrRunInProgress
	}

	// Shutdown may have started while the lock was acquired.
	manualRuns.mutex.Lock()
	if manualRuns.shutdown {
		manualRuns.mutex.Unlock()
		manualRuns.release(connection, pipelineID)
		return "", ErrServerShutdown
	}
	manualRuns.waiter.Add(1)
	manualRuns.mutex.Unlock()

	if beforeRun != nil {
		if err := beforeRun(runID); err != nil {
			manualRuns.waiter.Done()
			manualRuns.release(connection, pipelineID)
			return "", err
		}
	}

	started = true
	go manualRuns.run(connection, pipelineID, runID, window)
	return runID, nil
}

// run executes one manual run and releases its lock and connection when the
// run has recorded its row.
func (manualRuns *ManualRuns) run(connection *sql.Conn, pipelineID, runID string, window Window) {
	defer manualRuns.releaseSlot()
	defer manualRuns.waiter.Done()
	defer manualRuns.release(connection, pipelineID)

	_, err := manualRuns.Runner.Run(manualRuns.runContext, pipelineID,
		RunOptions{RunID: runID, Window: &window, Lock: connection})
	if err != nil {
		manualRuns.Runner.logger().Error("manual pipeline run",
			"pipeline", pipelineID, "run", runID, "error", err)
	}
}

// releaseSlot frees one concurrent-manual-run slot.
func (manualRuns *ManualRuns) releaseSlot() {
	manualRuns.mutex.Lock()
	manualRuns.running--
	manualRuns.mutex.Unlock()
}

// release unlocks the pipeline lock and closes its connection.
func (manualRuns *ManualRuns) release(connection *sql.Conn, pipelineID string) {
	manualRuns.Runner.releaseLock(connection, advisoryUnlockStatement, pipelineID)
	_ = connection.Close()
}

// Shutdown waits for running manual runs until ctx ends, then cancels them
// with ErrServerShutdown and waits until they have recorded their rows.
func (manualRuns *ManualRuns) Shutdown(ctx context.Context) error {
	manualRuns.mutex.Lock()
	manualRuns.shutdown = true
	manualRuns.mutex.Unlock()

	finished := make(chan struct{})
	go func() {
		manualRuns.waiter.Wait()
		close(finished)
	}()
	select {
	case <-finished:
		return nil
	case <-ctx.Done():
	}

	manualRuns.cancel(ErrServerShutdown)
	<-finished
	return ctx.Err()
}

// validateManualWindow checks a manual window against the pipeline's schedule
// and the database clock.
func validateManualWindow(window Window, maxCatchUp config.Duration, retention time.Duration, now time.Time) error {
	if window.Start.Nanosecond() != 0 || window.End.Nanosecond() != 0 {
		return WindowError{Message: "window start and end must be whole seconds"}
	}
	if !window.Start.Before(window.End) {
		return WindowError{Message: "window start must be before window end"}
	}
	if window.End.Sub(window.Start) > time.Duration(maxCatchUp) {
		return WindowError{Message: fmt.Sprintf("window is longer than max_catch_up (%s)", time.Duration(maxCatchUp))}
	}
	if window.End.After(now) {
		return WindowError{Message: "window end is after the database clock"}
	}
	if window.Start.Before(now.Add(-retention)) {
		return WindowError{Message: fmt.Sprintf("window start is before the output's retention (%s)", retention)}
	}
	return nil
}

// LastRuns returns the newest run of each pipeline, keyed by pipeline id. A
// lateral probe per id walks the pipeline_runs_pipeline_started index once for
// each requested pipeline; DISTINCT ON would read every run row.
func LastRuns(ctx context.Context, db *gorm.DB, pipelineIDs []string) (map[string]RunSummary, error) {
	summaries := make(map[string]RunSummary, len(pipelineIDs))
	if len(pipelineIDs) == 0 {
		return summaries, nil
	}

	array, arguments := database.TextArray(pipelineIDs)
	var rows []lastRunRow
	err := db.WithContext(ctx).Raw(`
		SELECT runs.* FROM unnest(`+array+`) AS ids(pipeline_id)
		CROSS JOIN LATERAL (
			SELECT id, pipeline_id, status, trigger, records_written, started_at, finished_at
			FROM pipeline_runs
			WHERE pipeline_runs.pipeline_id = ids.pipeline_id
			ORDER BY started_at DESC, id DESC
			LIMIT 1
		) AS runs`, arguments...).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("read the last run of %d pipelines: %w", len(pipelineIDs), err)
	}
	for _, row := range rows {
		summaries[row.PipelineID] = RunSummary{
			ID:             row.ID,
			Status:         RunStatus(row.Status),
			Trigger:        Trigger(row.Trigger),
			RecordsWritten: row.RecordsWritten,
			StartedAt:      row.StartedAt,
			FinishedAt:     row.FinishedAt,
		}
	}
	return summaries, nil
}

// lastScheduledRow is one row of the newest-scheduled-run probe.
type lastScheduledRow struct {
	PipelineID string    `gorm:"column:pipeline_id"`
	StartedAt  time.Time `gorm:"column:started_at"`
}

// LastScheduledStarts returns when the newest SCHEDULED run of each pipeline
// started, keyed by pipeline id; pipelines without one are absent.
func LastScheduledStarts(ctx context.Context, db *gorm.DB, pipelineIDs []string) (map[string]time.Time, error) {
	starts := make(map[string]time.Time, len(pipelineIDs))
	if len(pipelineIDs) == 0 {
		return starts, nil
	}

	array, arguments := database.TextArray(pipelineIDs)
	var rows []lastScheduledRow
	err := db.WithContext(ctx).Raw(`
		SELECT runs.pipeline_id, runs.started_at FROM unnest(`+array+`) AS ids(pipeline_id)
		CROSS JOIN LATERAL (
			SELECT pipeline_id, started_at
			FROM pipeline_runs
			WHERE pipeline_runs.pipeline_id = ids.pipeline_id
			  AND trigger = 'SCHEDULED'
			ORDER BY started_at DESC, id DESC
			LIMIT 1
		) AS runs`, arguments...).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("read the last scheduled start of %d pipelines: %w", len(pipelineIDs), err)
	}
	for _, row := range rows {
		starts[row.PipelineID] = row.StartedAt
	}
	return starts, nil
}

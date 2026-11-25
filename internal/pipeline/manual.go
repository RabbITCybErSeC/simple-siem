package pipeline

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
)

// NewManualRuns returns the manual-run supervisor of one process.
func NewManualRuns(runner *Runner) *ManualRuns {
	runContext, cancel := context.WithCancelCause(context.Background())
	return &ManualRuns{Runner: runner, runContext: runContext, cancel: cancel}
}

// Start validates the window, then reserves a slot, takes the pipeline lock,
// reserves a run id, and starts the run in the background. beforeRun runs
// after the lock and id are held, before the goroutine starts; an error
// releases the lock and starts nothing.
func (manualRuns *ManualRuns) Start(ctx context.Context, pipelineID string, window Window,
	beforeRun func(runID string) error) (string, error) {
	runner := manualRuns.Runner
	configured, found := runner.Pipeline(pipelineID)
	if !found {
		return "", fmt.Errorf("%w %q", ErrUnknownPipeline, pipelineID)
	}
	var now time.Time
	var runID string
	err := runner.Database.WithContext(ctx).Raw("SELECT now(), uuidv7()::text").Row().Scan(&now, &runID)
	if err != nil {
		return "", fmt.Errorf("pipeline %q: read the database clock and reserve a run id: %w", pipelineID, err)
	}
	shape, _ := phaseOneShape(configured)
	retention, _ := OutputDurations(runner.Files, shape.Output)
	if err := validateManualWindow(window, configured.Schedule.MaxCatchUp, retention, now); err != nil {
		return "", err
	}

	// Reserving the slot and the wait-group count in one critical section
	// keeps Shutdown from missing a run that is about to start.
	manualRuns.mutex.Lock()
	switch {
	case manualRuns.shutdown:
		manualRuns.mutex.Unlock()
		return "", ErrServerShutdown
	case manualRuns.running >= maxManualRuns:
		manualRuns.mutex.Unlock()
		return "", ErrManualRunCapacity
	default:
		manualRuns.running++
		manualRuns.waiter.Add(1)
	}
	manualRuns.mutex.Unlock()
	started := false
	defer func() {
		if !started {
			manualRuns.releaseSlot()
			manualRuns.waiter.Done()
		}
	}()

	connection, acquired, err := runner.acquireLock(ctx, advisoryLockStatement, pipelineID)
	if err != nil {
		return "", fmt.Errorf("pipeline %q: %w", pipelineID, err)
	}
	if !acquired {
		_ = connection.Close()
		return "", ErrRunInProgress
	}

	if beforeRun != nil {
		if err := beforeRun(runID); err != nil {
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

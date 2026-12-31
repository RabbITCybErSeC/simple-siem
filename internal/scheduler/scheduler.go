package scheduler

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/pipeline"
)

// Retry delays after the 1st and 2nd real failure, so a transient outage is
// not skipped after 45 seconds. The 3rd failure hits maxFailedAttempts and is
// skipped on the next tick. The replica-lock release is bounded so a wedged
// database socket cannot hang process exit.
const (
	firstRetryDelay  = time.Minute
	secondRetryDelay = 5 * time.Minute

	replicaLockReleaseTimeout = 5 * time.Second
)

// New returns a loop that runs the due work of one process.
func New(dependencies Dependencies) *Loop {
	stopContext, stop := context.WithCancel(context.Background())
	workContext, cancelWork := context.WithCancelCause(context.Background())
	loop := &Loop{
		dependencies: dependencies,
		running:      make(map[string]bool),
		slots:        make(chan struct{}, maxConcurrentWork),
		stopContext:  stopContext,
		stop:         stop,
		workContext:  workContext,
		cancelWork:   cancelWork,
	}
	for _, configured := range dependencies.Files.Pipelines {
		if time.Duration(configured.Schedule.Every) <= 0 {
			loop.logger().Info("pipeline not scheduled; runs only manually", "pipeline", configured.ID)
		}
	}
	return loop
}

// Run ticks at once and then every tickInterval until ctx ends or Shutdown
// starts.
func (loop *Loop) Run(ctx context.Context) {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		if err := loop.Tick(ctx); err != nil {
			loop.logger().Error("scheduler tick", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-loop.stopContext.Done():
			return
		case <-ticker.C:
		}
	}
}

// Tick starts every due work item without waiting for it. A replica that does
// not hold the replica lock does nothing.
func (loop *Loop) Tick(ctx context.Context) error {
	loop.tickMutex.Lock()
	defer loop.tickMutex.Unlock()

	if loop.isStopped() {
		return nil
	}
	acquired, err := loop.acquireReplicaLock(ctx)
	if err != nil {
		return err
	}
	if !acquired {
		return nil
	}

	var now time.Time
	if err := loop.dependencies.Database.WithContext(ctx).Raw("SELECT now()").Scan(&now).Error; err != nil {
		return fmt.Errorf("scheduler: read the database clock: %w", err)
	}

	if _, err := detection.PruneExpiredActivity(ctx, loop.dependencies.Database); err != nil {
		loop.logger().Warn("scheduler prune expired detection activity", "error", err)
	}
	loop.startMaintenance(ctx, now)
	if err := loop.startPipelines(ctx, now); err != nil {
		return err
	}
	if err := loop.startDetections(ctx, now); err != nil {
		return err
	}
	return nil
}

// startPipelines starts the scheduled run of every due pipeline.
func (loop *Loop) startPipelines(ctx context.Context, now time.Time) error {
	ids := make([]string, 0, len(loop.dependencies.Files.Pipelines))
	for _, configured := range loop.dependencies.Files.Pipelines {
		if time.Duration(configured.Schedule.Every) > 0 {
			ids = append(ids, configured.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	starts, err := pipeline.LastScheduledStarts(ctx, loop.dependencies.Database, ids)
	if err != nil {
		return fmt.Errorf("scheduler: %w", err)
	}
	for _, configured := range loop.dependencies.Files.Pipelines {
		every := time.Duration(configured.Schedule.Every)
		if every <= 0 {
			continue
		}
		if last, ran := starts[configured.ID]; ran && now.Sub(last) < every {
			continue
		}
		pipelineID := configured.ID
		loop.start("pipeline:"+pipelineID, func() {
			var runID string
			err := loop.dependencies.Database.WithContext(loop.workContext).
				Raw("SELECT uuidv7()::text").Scan(&runID).Error
			if err != nil {
				loop.logger().Error("reserve the run id of a scheduled pipeline",
					"pipeline", pipelineID, "error", err)
				return
			}
			result, err := loop.dependencies.Pipelines.Run(loop.workContext, pipelineID,
				pipeline.RunOptions{RunID: runID})
			if err != nil {
				loop.logger().Error("scheduled pipeline run",
					"pipeline", pipelineID, "error", err)
				return
			}
			if result.Status != pipeline.StatusOK {
				loop.logger().Warn("scheduled pipeline run",
					"pipeline", pipelineID, "run", result.RunID,
					"status", result.Status, "error", result.Error)
			}
		})
	}
	return nil
}

// startDetections starts one item for every active detection with a due
// window or a retention skip to write.
func (loop *Loop) startDetections(ctx context.Context, now time.Time) error {
	runtimeStates, err := detection.RuntimeStates(ctx, loop.dependencies.Database, loop.dependencies.Registry)
	if err != nil {
		return fmt.Errorf("scheduler: %w", err)
	}
	detectionIDs := make([]string, 0, len(loop.dependencies.Registry.Manifests))
	inputDatasets := make([]string, 0, len(loop.dependencies.Registry.Manifests))
	for detectionID, manifest := range loop.dependencies.Registry.Manifests {
		if _, inactive := loop.dependencies.Registry.Inactive[detectionID]; inactive {
			continue
		}
		status := runtimeStates[detectionID].Status
		if status != string(alerts.RuntimeStatusEnabled) && status != string(alerts.RuntimeStatusShadow) {
			continue
		}
		detectionIDs = append(detectionIDs, detectionID)
		for _, input := range manifest.Inputs {
			inputDatasets = append(inputDatasets, input.Dataset)
		}
	}
	if len(detectionIDs) == 0 {
		return nil
	}
	slices.Sort(detectionIDs)

	progress, err := detection.ScheduledProgress(ctx, loop.dependencies.Database, detectionIDs)
	if err != nil {
		return fmt.Errorf("scheduler: %w", err)
	}
	watermarks, err := loop.dependencies.Store.Watermarks(ctx, inputDatasets)
	if err != nil {
		return fmt.Errorf("scheduler: %w", err)
	}

	due := make([]string, 0, len(detectionIDs))
	for _, detectionID := range detectionIDs {
		manifest := loop.dependencies.Registry.Manifests[detectionID]
		if loop.detectionDue(manifest, progress[detectionID], watermarks, now) {
			due = append(due, detectionID)
		}
	}
	if len(due) == 0 {
		return nil
	}

	// shortcut: round-robin start order, Phase 3 fair pool.
	loop.mutex.Lock()
	cursor := loop.detectionCursor
	loop.mutex.Unlock()
	startIndex := 0
	for index, detectionID := range due {
		if detectionID > cursor {
			startIndex = index
			break
		}
	}

	lastStarted := ""
	for offset := 0; offset < len(due); offset++ {
		detectionID := due[(startIndex+offset)%len(due)]
		registration := loop.dependencies.Registry.Registrations[detectionID]
		manifest := loop.dependencies.Registry.Manifests[detectionID]
		skipBefore := runtimeStates[detectionID].SkipBefore
		started := loop.start("detection:"+detectionID, func() {
			loop.runDetection(registration, manifest, watermarks, now, skipBefore)
		})
		if started {
			lastStarted = detectionID
		}
	}
	if lastStarted != "" {
		loop.mutex.Lock()
		loop.detectionCursor = lastStarted
		loop.mutex.Unlock()
	}
	return nil
}

// detectionDue reports whether a detection has a due window or a retention
// skip to write. Detections whose inputs are not ready are never due, and a
// failed window waits out its retry backoff.
func (loop *Loop) detectionDue(manifest config.DetectionManifest, progress detection.Progress,
	watermarks map[string]dataset.Watermark, now time.Time) bool {
	ready, ok := smallestWatermark(manifest.Inputs, watermarks)
	if !ok {
		return false
	}
	every := time.Duration(manifest.Window.Every)
	next := nextWindowEnd(progress, ready, every)
	if next.Equal(progress.PendingEnd) && inRetryBackoff(progress, now) {
		return false
	}
	if !next.After(ready) {
		return true
	}
	retention := loop.shortestRetention(manifest.Inputs)
	if retention <= 0 {
		return false
	}
	size := time.Duration(manifest.Window.Size)
	return next.Add(-size).Before(now.Add(-retention))
}

// inRetryBackoff reports whether the newest failure of the pending window is
// still inside the wait before the next attempt. Once a window has reached
// maxFailedAttempts there is no further attempt, so it is due to be skipped.
func inRetryBackoff(progress detection.Progress, now time.Time) bool {
	if progress.Failures <= 0 || progress.Failures >= maxFailedAttempts {
		return false
	}
	return now.Before(progress.LastFailedAt.Add(retryBackoff(progress.Failures)))
}

// retryBackoff is the wait after the 1st and 2nd real failed attempts.
func retryBackoff(failures int) time.Duration {
	switch failures {
	case 1:
		return firstRetryDelay
	case 2:
		return secondRetryDelay
	default:
		return 0
	}
}

// runDetection runs a detection's due windows oldest first, stopping at the
// first window that does not finish OK.
func (loop *Loop) runDetection(registration detection.Registration, manifest config.DetectionManifest,
	watermarks map[string]dataset.Watermark, now time.Time, skipBefore *time.Time) {
	progress, err := detection.ScheduledProgress(loop.workContext, loop.dependencies.Database,
		[]string{manifest.ID})
	if err != nil {
		loop.logger().Error("read the scheduled progress of a detection",
			"detection", manifest.ID, "error", err)
		return
	}
	detectionProgress := progress[manifest.ID]
	ready, ok := smallestWatermark(manifest.Inputs, watermarks)
	if !ok {
		return
	}
	every := time.Duration(manifest.Window.Every)
	size := time.Duration(manifest.Window.Size)
	next := nextWindowEnd(detectionProgress, ready, every)
	if skipBefore != nil && next.Before(*skipBefore) {
		intervals := (skipBefore.Sub(next) + every - 1) / every
		first := next.Add(intervals * every)
		skippedStart := next.Add(-size)
		skippedEnd := first.Add(-every)
		_, err := loop.dependencies.Detections.RecordSkip(loop.workContext, registration,
			skippedStart, skippedEnd, detection.SkipReasonDisabled)
		if err != nil {
			loop.logger().Error("skip detection windows missed while disabled",
				"detection", manifest.ID, "from", skippedStart,
				"to", skippedEnd, "error", err)
			return
		}
		loop.logger().Warn("skipped detection windows missed while disabled",
			"detection", manifest.ID, "from", skippedStart, "to", skippedEnd)
		next = first
	}
	if retention := loop.shortestRetention(manifest.Inputs); retention > 0 {
		floor := now.Add(-retention)
		if next.Add(-size).Before(floor) {
			skippedStart := next.Add(-size)
			intervals := (floor.Sub(skippedStart) + every - 1) / every
			first := next.Add(intervals * every)
			skippedEnd := first.Add(-every)
			_, err := loop.dependencies.Detections.RecordSkip(loop.workContext, registration,
				skippedStart, skippedEnd, detection.SkipReasonRetention)
			if err != nil {
				loop.logger().Error("skip detection windows older than input retention",
					"detection", manifest.ID, "from", skippedStart,
					"to", skippedEnd, "error", err)
				return
			}
			loop.logger().Warn("skipped detection windows older than input retention",
				"detection", manifest.ID, "from", skippedStart, "to", skippedEnd)
			next = first
		}
	}
	if next.Equal(detectionProgress.PendingEnd) {
		if inRetryBackoff(detectionProgress, now) {
			return
		}
		if detectionProgress.Failures >= maxFailedAttempts {
			_, err := loop.dependencies.Detections.RecordSkip(loop.workContext, registration,
				next.Add(-size), next, detection.SkipReasonFailedAttempts)
			if err != nil {
				loop.logger().Error("skip a detection window after repeated failures",
					"detection", manifest.ID, "windowEnd", next, "error", err)
				return
			}
			loop.logger().Error("skipped a detection window after repeated failures",
				"detection", manifest.ID, "windowEnd", next)
			next = next.Add(every)
		}
	}
	ran := 0
	for !next.After(ready) && ran < maxWindowsPerTick && loop.stopContext.Err() == nil {
		result, err := loop.dependencies.Detections.RunWindow(loop.workContext, registration, next,
			detection.RunOptions{Scheduled: true})
		if errors.Is(err, detection.ErrInputNotReady) {
			return
		}
		if err != nil {
			loop.logger().Error("scheduled detection window",
				"detection", manifest.ID, "windowEnd", next, "error", err)
			return
		}
		if result.Status != detection.RunStatusOK {
			loop.logger().Warn("scheduled detection window",
				"detection", manifest.ID, "run", result.RunID,
				"windowEnd", next, "status", result.Status, "error", result.Error)
			return
		}
		ran++
		next = next.Add(every)
	}
}

// shortestRetention returns the shortest input retention, or zero when no
// configured output names one.
func (loop *Loop) shortestRetention(inputs []config.DetectionInput) time.Duration {
	shortest := time.Duration(0)
	for _, input := range inputs {
		retention := loop.datasetRetention(input.Dataset)
		if retention <= 0 {
			continue
		}
		if shortest == 0 || retention < shortest {
			shortest = retention
		}
	}
	return shortest
}

// datasetRetention returns the retention of the output with this dataset name.
func (loop *Loop) datasetRetention(datasetName string) time.Duration {
	for _, configured := range loop.dependencies.Files.Pipelines {
		output, found := configured.Outputs[datasetName]
		if !found {
			continue
		}
		retention, _ := pipeline.OutputDurations(loop.dependencies.Files, output)
		return retention
	}
	return 0
}

// smallestWatermark returns the smallest dataset watermark over the inputs,
// and false when an input has none.
func smallestWatermark(inputs []config.DetectionInput,
	watermarks map[string]dataset.Watermark) (time.Time, bool) {
	var ready time.Time
	for _, input := range inputs {
		watermark, found := watermarks[input.Dataset]
		if !found || watermark.DatasetWatermark.IsZero() {
			return time.Time{}, false
		}
		if ready.IsZero() || watermark.DatasetWatermark.Before(ready) {
			ready = watermark.DatasetWatermark
		}
	}
	return ready, !ready.IsZero()
}

// nextWindowEnd is the first window end a detection should run: after its last
// finished window, else its first failed window, else the input watermark
// rounded down to every since the Unix epoch.
func nextWindowEnd(progress detection.Progress, ready time.Time, every time.Duration) time.Time {
	switch {
	case !progress.LastDone.IsZero():
		return progress.LastDone.Add(every)
	case !progress.PendingEnd.IsZero():
		return progress.PendingEnd
	default:
		epoch := time.Unix(0, 0).UTC()
		return epoch.Add(ready.Sub(epoch) / every * every)
	}
}

// startMaintenance starts the daily maintenance item when it is due.
func (loop *Loop) startMaintenance(ctx context.Context, now time.Time) {
	loop.mutex.Lock()
	attemptDue := loop.lastMaintenanceAttempt.IsZero() ||
		now.Sub(loop.lastMaintenanceAttempt) >= maintenanceRetry
	loop.mutex.Unlock()
	if !attemptDue {
		return
	}

	due, err := loop.maintenanceDue(ctx)
	if err != nil {
		loop.logger().Error("check whether maintenance is due", "error", err)
		return
	}
	if !due {
		return
	}
	started := loop.start("maintenance", func() {
		if err := loop.maintain(loop.workContext); err != nil {
			loop.logger().Error("scheduler maintenance", "error", err)
		}
	})
	if !started {
		return
	}
	loop.mutex.Lock()
	loop.lastMaintenanceAttempt = now
	loop.mutex.Unlock()
}

// start runs one work item in the background unless the loop stopped, the item
// is already running, or no slot is free.
func (loop *Loop) start(key string, run func()) bool {
	loop.mutex.Lock()
	if loop.stopped || loop.running[key] {
		loop.mutex.Unlock()
		return false
	}
	select {
	case loop.slots <- struct{}{}:
	default:
		loop.mutex.Unlock()
		return false
	}
	// shortcut: first come first served, Phase 3 fair pool.
	loop.running[key] = true
	loop.waiter.Add(1)
	loop.mutex.Unlock()

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				loop.logger().Error("scheduler item panicked", "item", key, "panic", recovered)
			}
			<-loop.slots
			loop.mutex.Lock()
			delete(loop.running, key)
			loop.mutex.Unlock()
			loop.waiter.Done()
		}()
		run()
	}()
	return true
}

// acquireReplicaLock makes sure this replica holds the session advisory lock
// that decides which replica runs ticks.
func (loop *Loop) acquireReplicaLock(ctx context.Context) (bool, error) {
	if loop.lockConnection != nil {
		if err := loop.lockConnection.PingContext(ctx); err == nil {
			return true, nil
		}
		_ = loop.lockConnection.Close()
		loop.lockConnection = nil
	}

	sqlDatabase, err := loop.dependencies.Database.DB()
	if err != nil {
		return false, fmt.Errorf("scheduler: read the connection pool: %w", err)
	}
	connection, err := sqlDatabase.Conn(ctx)
	if err != nil {
		return false, fmt.Errorf("scheduler: reserve the replica lock connection: %w", err)
	}
	var acquired bool
	err = connection.QueryRowContext(ctx,
		"SELECT pg_try_advisory_lock(hashtextextended($1, 0))", replicaLockKey).Scan(&acquired)
	if err != nil {
		_ = connection.Close()
		return false, fmt.Errorf("scheduler: take the replica lock: %w", err)
	}
	if !acquired {
		_ = connection.Close()
		return false, nil
	}
	// shortcut: session lock dies with its connection (simple-siem-6ne); Phase 3 leases with fencing replace it.
	loop.lockConnection = connection
	return true, nil
}

// releaseReplicaLock unlocks the replica lock and closes its connection. The
// unlock is bounded so a wedged database socket cannot hang process exit.
func (loop *Loop) releaseReplicaLock() {
	loop.tickMutex.Lock()
	defer loop.tickMutex.Unlock()
	if loop.lockConnection == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), replicaLockReleaseTimeout)
	defer cancel()
	_, err := loop.lockConnection.ExecContext(ctx,
		"SELECT pg_advisory_unlock(hashtextextended($1, 0))", replicaLockKey)
	if err != nil {
		loop.logger().Warn("release the scheduler replica lock", "error", err)
		// Drop the physical connection rather than returning a still-locked
		// session to the pool.
		_ = loop.lockConnection.Raw(func(any) error { return driver.ErrBadConn })
	}
	_ = loop.lockConnection.Close()
	loop.lockConnection = nil
}

// Shutdown stops the loop, waits for running items within ctx, and releases
// its replica lock. At the deadline it cancels the work with both shutdown
// causes and returns ctx.Err.
func (loop *Loop) Shutdown(ctx context.Context) error {
	loop.mutex.Lock()
	if !loop.stopped {
		loop.stopped = true
		loop.stop()
	}
	loop.mutex.Unlock()

	finished := make(chan struct{})
	go func() {
		loop.waiter.Wait()
		close(finished)
	}()
	var shutdownError error
	select {
	case <-finished:
	case <-ctx.Done():
		shutdownError = ctx.Err()
		loop.cancelWork(errors.Join(pipeline.ErrServerShutdown, detection.ErrServerShutdown))
		<-finished
	}
	loop.releaseReplicaLock()
	return shutdownError
}

func (loop *Loop) isStopped() bool {
	loop.mutex.Lock()
	defer loop.mutex.Unlock()
	return loop.stopped
}

// logger returns the configured logger or the process default.
func (loop *Loop) logger() *slog.Logger {
	if loop.dependencies.Logger != nil {
		return loop.dependencies.Logger
	}
	return slog.Default()
}

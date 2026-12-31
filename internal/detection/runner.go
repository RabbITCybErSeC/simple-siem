package detection

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"gorm.io/gorm"
)

// Errors the caller distinguishes: an inactive detection never runs, and an
// unknown or unready window records no run.
var (
	ErrDetectionInactive = errors.New("detection is inactive")
	ErrUnknownDetection  = errors.New("unknown detection")
	ErrInputNotReady     = errors.New("input is not ready")
	ErrInvalidWindow     = errors.New("invalid window")
	ErrRunInProgress     = errors.New("a run of this detection window is in progress")
	ErrInvalidSkipReason = errors.New("invalid skip reason")
)

// ErrServerShutdown marks a run canceled by the process leaving, so it is not
// a failed attempt and the window is retried on restart. It mirrors
// pipeline.ErrServerShutdown without importing the pipeline package.
var ErrServerShutdown = errors.New("interrupted by server shutdown")

// errApplyAlerts marks an alert application failure, so the run records a
// FAILED row instead of returning with no row.
var errApplyAlerts = errors.New("apply alerts")

// persistenceTimeout is the write allowance added to a run's evaluation budget.
// The run transaction runs without the caller's cancellation, so a canceled
// run still leaves its row.
const persistenceTimeout = 5 * time.Second

// inactiveError prints exactly the registry warning while still matching
// ErrDetectionInactive.
type inactiveError struct {
	warning string
}

// appliedProposals is the outcome of applying one run's proposals.
type appliedProposals struct {
	stored       []Proposal
	created      int
	merged       int
	deduplicated int
}

// identifiedProposal pairs a proposal with its computed identity.
type identifiedProposal struct {
	proposal Proposal
	identity Identity
}

// Runner evaluates one detection window and records the run and its
// proposals.
type Runner struct {
	Database *gorm.DB
	Store    dataset.Store
	Registry Registry
	Logger   *slog.Logger
	Alerts   *alerts.Service

	activeMutex sync.Mutex
	active      map[string]int
}

func (failure inactiveError) Error() string {
	return failure.warning
}

func (failure inactiveError) Is(target error) bool {
	return target == ErrDetectionInactive
}

// RunWindow evaluates and records one window ending at windowEnd. The
// returned error is non-nil only when no run row was written: an inactive or
// unknown detection, a window the database rejects, an input that is not
// ready, or the database itself. A failure to apply alerts still records a
// FAILED run row and returns that result.
func (runner *Runner) RunWindow(ctx context.Context, registration Registration, windowEnd time.Time, options RunOptions) (RunResult, error) {
	manifest, err := config.ParseDetectionManifest(registration.Manifest)
	if err != nil {
		return RunResult{}, fmt.Errorf("detection manifest: %w", err)
	}
	if warning, inactive := runner.Registry.Inactive[manifest.ID]; inactive {
		return RunResult{}, inactiveError{warning: warning}
	}
	if _, known := runner.Registry.Manifests[manifest.ID]; !known {
		return RunResult{}, fmt.Errorf("%w: %s", ErrUnknownDetection, manifest.ID)
	}

	if windowEnd.Nanosecond() != 0 {
		return RunResult{}, fmt.Errorf("%w: window end %s is not a whole second",
			ErrInvalidWindow, windowEnd.Format(time.RFC3339Nano))
	}
	trigger := TriggerManual
	if options.Scheduled {
		trigger = TriggerScheduled
	}
	var databaseNow time.Time
	if err := runner.Database.WithContext(ctx).Raw("SELECT now()").Scan(&databaseNow).Error; err != nil {
		return RunResult{}, fmt.Errorf("read the database clock: %w", err)
	}
	if windowEnd.After(databaseNow) {
		return RunResult{}, fmt.Errorf("%w: window end %s is in the future (database time %s)",
			ErrInvalidWindow, formatInstant(windowEnd), formatInstant(databaseNow))
	}

	windowStart := windowEnd.Add(-time.Duration(manifest.Window.Size))
	if err := runner.checkInputsReady(ctx, manifest, windowEnd); err != nil {
		return RunResult{}, err
	}

	// The run transaction takes the window's advisory lock before reading the
	// revision and holds it through the insert, so concurrent runs of one
	// detection window are serialised and each gets the next revision. The
	// evaluation runs inside it so the window and the row share one revision.
	// The deadline covers waiting behind one run plus a full evaluation and the
	// writes, and survives the caller's cancellation so a canceled run still
	// leaves its row. lock_timeout caps the wait at one run, so a waiter that
	// does acquire the lock still has its whole budget to evaluate.
	runAllowance := RunBound(manifest)
	transactionContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*runAllowance)
	defer cancel()

	var result RunResult
	var startedAt time.Time
	// shortcut: evaluation holds the window-lock transaction (one pooled connection per run for up to the evaluation budget); reserve the revision in a short transaction and evaluate outside it when the Phase 3 scheduler runs detections concurrently (bead simple-siem-tc3).
	err = runner.Database.WithContext(transactionContext).Transaction(func(transaction *gorm.DB) error {
		revision, err := reserveRun(transaction, manifest, windowStart, windowEnd, runAllowance, options.NoWait)
		if err != nil {
			return err
		}
		runner.beginRun(manifest.ID)
		defer runner.endRun(manifest.ID)

		window := Window{
			Start:    windowStart,
			End:      windowEnd,
			Revision: revision,
			reader:   runner.Store,
			inputs:   declaredInputs(manifest),
			budget:   newRowBudget(manifest.Budgets.MaxRows),
		}
		// clock_timestamp(), not now(): now() is the transaction start, so
		// both ends of one run's transaction would share it and every run
		// would report a zero duration. Both still come from the database.
		if err := transaction.Raw("SELECT clock_timestamp()").Scan(&startedAt).Error; err != nil {
			return fmt.Errorf("read the database clock: %w", err)
		}
		outcome := evaluate(ctx, manifest, registration.Logic, window)

		result = RunResult{
			Status:      outcome.status,
			Trigger:     trigger,
			WindowStart: windowStart,
			WindowEnd:   windowEnd,
			Revision:    revision,
			RowsRead:    window.budget.count(),
			Mode:        RunModeShadow,
		}
		if outcome.status == RunStatusOK {
			result.Proposals = len(outcome.proposals)
		}
		if outcome.err != nil {
			result.Error = outcome.err.Error()
		}

		var finishedAt time.Time
		if err := transaction.Raw("SELECT clock_timestamp()").Scan(&finishedAt).Error; err != nil {
			return fmt.Errorf("read the database clock: %w", err)
		}
		result.DurationMs = finishedAt.Sub(startedAt).Milliseconds()
		run := runRow{
			DetectionID:      manifest.ID,
			DetectionVersion: manifest.Version,
			Status:           string(result.Status),
			WindowStart:      windowStart,
			WindowEnd:        windowEnd,
			Revision:         revision,
			RowsRead:         result.RowsRead,
			Proposals:        result.Proposals,
			Mode:             string(RunModeShadow),
			Trigger:          string(trigger),
			Error:            dataset.OptionalText(result.Error),
			StartedAt:        startedAt,
			FinishedAt:       &finishedAt,
		}
		if err := transaction.Create(&run).Error; err != nil {
			return fmt.Errorf("insert the run record: %w", err)
		}
		result.RunID = run.ID
		if outcome.status != RunStatusOK {
			return nil
		}

		if err := alerts.EnsureRuntime(transaction, manifest.ID, manifest.InitialStatus); err != nil {
			return fmt.Errorf("register the detection runtime: %w", err)
		}
		// A run that could apply holds the detection lock while it reads the
		// status, so a run that waited sees the switch the previous run left.
		if runner.Alerts != nil && !options.Shadow && len(outcome.proposals) > 0 {
			if err := alerts.LockDetection(transaction, manifest.ID); err != nil {
				return fmt.Errorf("%w: %w", errApplyAlerts, err)
			}
		}
		status, err := alerts.Status(transaction, manifest.ID)
		if err != nil {
			return fmt.Errorf("read the detection status: %w", err)
		}
		mode := RunModeShadow
		if status == alerts.RuntimeStatusEnabled && !options.Shadow {
			if runner.Alerts != nil {
				mode = RunModeEnabled
			} else {
				runner.Logger.Warn("detection is ENABLED but the runner has no alert service; storing proposals", "detection", manifest.ID)
			}
		}

		storedProposals := outcome.proposals
		if mode == RunModeEnabled {
			applied, err := runner.applyEnabledProposals(transactionContext, transaction, manifest, run.ID, outcome.proposals)
			if err != nil {
				return err
			}
			storedProposals = applied.stored
			result.AlertsCreated = applied.created
			result.AlertsMerged = applied.merged
			result.ProposalsDeduplicated = applied.deduplicated
		}

		if len(storedProposals) > 0 {
			rows, err := proposalRows(storedProposals, run.ID, manifest)
			if err != nil {
				return err
			}
			if err := transaction.Create(&rows).Error; err != nil {
				return fmt.Errorf("insert detection proposals: %w", err)
			}
		}

		result.Mode = mode
		err = transaction.Model(&runRow{}).Where("id = ?", run.ID).Updates(map[string]any{
			"mode":                   string(result.Mode),
			"alerts_created":         result.AlertsCreated,
			"alerts_merged":          result.AlertsMerged,
			"proposals_deduplicated": result.ProposalsDeduplicated,
		}).Error
		if err != nil {
			return fmt.Errorf("update the run counters: %w", err)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errApplyAlerts) {
			runner.Logger.Error("apply alerts", "detection", manifest.ID, "error", err)
			failureContext, cancelFailure := context.WithTimeout(context.WithoutCancel(ctx), persistenceTimeout)
			defer cancelFailure()
			return runner.recordApplyFailure(failureContext, manifest, result, startedAt)
		}
		return RunResult{}, fmt.Errorf("detection %q: %w", manifest.ID, err)
	}

	return result, nil
}

// applyEnabledProposals applies proposals in ascending identity-hash order. The
// caller holds the detection lock, which serializes whole runs because the case
// hook locks rows every identity of the detection shares; the hash order only
// keeps one run's own identity locks in a stable order. After a guardrail trip
// it returns the proposals not yet applied, in that sorted order.
func (runner *Runner) applyEnabledProposals(ctx context.Context, transaction *gorm.DB,
	manifest config.DetectionManifest, runID string, proposals []Proposal) (appliedProposals, error) {
	policy := alerts.Policy{
		Mode:           alerts.Mode(manifest.Alerting.Mode),
		CoalesceWindow: time.Duration(manifest.Alerting.CoalesceWindow),
		MaxAlertSpan:   time.Duration(manifest.Alerting.MaxAlertSpan),
	}
	identified := make([]identifiedProposal, len(proposals))
	for index, proposal := range proposals {
		identity, err := ComputeIdentity(manifest.ID, manifest.Alerting, proposal.Subject)
		if err != nil {
			return appliedProposals{}, err
		}
		identified[index] = identifiedProposal{proposal: proposal, identity: identity}
	}
	slices.SortStableFunc(identified, func(left, right identifiedProposal) int {
		return cmp.Compare(left.identity.Hash, right.identity.Hash)
	})

	var applied appliedProposals
	for index, item := range identified {
		outcome, err := runner.Alerts.Apply(
			ctx, transaction, policy, alertProposal(manifest, runID, item.identity, item.proposal))
		if err != nil {
			return appliedProposals{}, fmt.Errorf("%w: %w", errApplyAlerts, err)
		}
		switch outcome.Action {
		case alerts.ActionCreated:
			applied.created++
		case alerts.ActionMerged:
			applied.merged++
		case alerts.ActionNoop:
			applied.deduplicated++
		}
		if outcome.GuardrailTripped {
			applied.stored = make([]Proposal, 0, len(identified)-index-1)
			for _, remaining := range identified[index+1:] {
				applied.stored = append(applied.stored, remaining.proposal)
			}
			break
		}
	}
	return applied, nil
}

// RecordSkip writes the skip record of a window the scheduler gives up on: a
// SCHEDULED FAILED run row with the reason as its error, and its audit event,
// in one transaction under the window lock.
func (runner *Runner) RecordSkip(ctx context.Context, registration Registration,
	windowStart, windowEnd time.Time, reason string) (RunResult, error) {
	manifest, err := config.ParseDetectionManifest(registration.Manifest)
	if err != nil {
		return RunResult{}, fmt.Errorf("detection manifest: %w", err)
	}
	if reason != SkipReasonFailedAttempts && reason != SkipReasonRetention {
		return RunResult{}, fmt.Errorf("%w: %q", ErrInvalidSkipReason, reason)
	}
	if windowStart.Nanosecond() != 0 || windowEnd.Nanosecond() != 0 {
		return RunResult{}, fmt.Errorf("%w: window start and end must be whole seconds", ErrInvalidWindow)
	}
	if !windowStart.Before(windowEnd) {
		return RunResult{}, fmt.Errorf("%w: window start must be before window end", ErrInvalidWindow)
	}

	runAllowance := RunBound(manifest)
	var skip runRow
	err = runner.Database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		revision, err := reserveRun(transaction, manifest, windowStart, windowEnd, runAllowance, false)
		if err != nil {
			return err
		}
		var now time.Time
		if err := transaction.Raw("SELECT now()").Scan(&now).Error; err != nil {
			return fmt.Errorf("read the database clock: %w", err)
		}
		skip = runRow{
			DetectionID:      manifest.ID,
			DetectionVersion: manifest.Version,
			Status:           string(RunStatusFailed),
			WindowStart:      windowStart,
			WindowEnd:        windowEnd,
			Revision:         revision,
			Mode:             string(RunModeShadow),
			Trigger:          string(TriggerScheduled),
			Error:            dataset.OptionalText(reason),
			StartedAt:        now,
			FinishedAt:       &now,
		}
		if err := transaction.Create(&skip).Error; err != nil {
			return fmt.Errorf("insert the skip record: %w", err)
		}
		return audit.Record(transaction, audit.Event{
			EventName:     "simple_siem.detection.window_skipped",
			EventCategory: "DETECTION",
			EventOutcome:  "SKIPPED",
			ActorType:     "SYSTEM",
			TargetType:    "DETECTION",
			TargetID:      manifest.ID,
			Action:        "skip_window",
			Changes: map[string]any{
				"runId":       skip.ID,
				"windowStart": formatInstant(windowStart),
				"windowEnd":   formatInstant(windowEnd),
				"reason":      reason,
			},
		})
	})
	if err != nil {
		return RunResult{}, fmt.Errorf("detection %q: record the skip: %w", manifest.ID, err)
	}
	return RunResult{
		RunID:       skip.ID,
		Status:      RunStatus(skip.Status),
		Trigger:     Trigger(skip.Trigger),
		WindowStart: skip.WindowStart,
		WindowEnd:   skip.WindowEnd,
		Revision:    skip.Revision,
		RowsRead:    skip.RowsRead,
		Mode:        RunMode(skip.Mode),
		DurationMs:  skip.FinishedAt.Sub(skip.StartedAt).Milliseconds(),
		Error:       *skip.Error,
	}, nil
}

// recordApplyFailure writes the FAILED row for a window whose alert
// application failed. Its own transaction takes the window lock, so the
// rolled-back attempt left no row and this one gets the next revision.
func (runner *Runner) recordApplyFailure(ctx context.Context, manifest config.DetectionManifest,
	result RunResult, startedAt time.Time) (RunResult, error) {
	runAllowance := RunBound(manifest)
	var failure runRow
	err := runner.Database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		revision, err := reserveRun(transaction, manifest, result.WindowStart, result.WindowEnd, runAllowance, false)
		if err != nil {
			return err
		}
		var finishedAt time.Time
		if err := transaction.Raw("SELECT clock_timestamp()").Scan(&finishedAt).Error; err != nil {
			return fmt.Errorf("read the database clock: %w", err)
		}
		failure = runRow{
			DetectionID:      manifest.ID,
			DetectionVersion: manifest.Version,
			Status:           string(RunStatusFailed),
			WindowStart:      result.WindowStart,
			WindowEnd:        result.WindowEnd,
			Revision:         revision,
			RowsRead:         result.RowsRead,
			Mode:             string(RunModeShadow),
			Trigger:          string(result.Trigger),
			Error:            dataset.OptionalText("apply alerts failed"),
			StartedAt:        startedAt,
			FinishedAt:       &finishedAt,
		}
		if err := transaction.Create(&failure).Error; err != nil {
			return fmt.Errorf("insert the failed run record: %w", err)
		}
		return nil
	})
	if err != nil {
		return RunResult{}, fmt.Errorf("detection %q: record the apply failure: %w", manifest.ID, err)
	}
	return RunResult{
		RunID:       failure.ID,
		Status:      RunStatus(failure.Status),
		Trigger:     Trigger(failure.Trigger),
		WindowStart: failure.WindowStart,
		WindowEnd:   failure.WindowEnd,
		Revision:    failure.Revision,
		RowsRead:    failure.RowsRead,
		Mode:        RunMode(failure.Mode),
		DurationMs:  failure.FinishedAt.Sub(failure.StartedAt).Milliseconds(),
		Error:       *failure.Error,
	}, nil
}

// proposalRows builds the stored proposal rows shared by the shadow path and
// the proposals left after a guardrail switch.
func proposalRows(proposals []Proposal, runID string, manifest config.DetectionManifest) ([]proposalRow, error) {
	rows := make([]proposalRow, len(proposals))
	for index, proposal := range proposals {
		identity, err := ComputeIdentity(manifest.ID, manifest.Alerting, proposal.Subject)
		if err != nil {
			return nil, err
		}
		details := proposal.Details
		if details == nil {
			details = map[string]string{}
		}
		evidence := make([]proposalEvidence, len(proposal.Evidence))
		for evidenceIndex, item := range proposal.Evidence {
			evidence[evidenceIndex] = proposalEvidence(item)
		}
		rows[index] = proposalRow{
			DetectionRunID: runID,
			IdentityHash:   identity.Hash,
			Identity:       identity.Values,
			Subject:        proposal.Subject,
			Summary:        proposal.Summary,
			Details:        details,
			Severity:       string(proposal.Severity),
			Evidence:       evidence,
		}
	}
	return rows, nil
}

// alertProposal converts one evaluated proposal to the alerts package.
func alertProposal(manifest config.DetectionManifest, runID string, identity Identity, proposal Proposal) alerts.Proposal {
	evidence := make([]alerts.Evidence, len(proposal.Evidence))
	for index, item := range proposal.Evidence {
		evidence[index] = alerts.Evidence(item)
	}
	return alerts.Proposal{
		DetectionID:           manifest.ID,
		DetectionVersion:      manifest.Version,
		DetectionRunID:        runID,
		IdentityHash:          identity.Hash,
		IdentitySchemaVersion: manifest.Alerting.IdentitySchemaVersion,
		Identity:              identity.Values,
		Subject:               proposal.Subject,
		Summary:               proposal.Summary,
		Details:               proposal.Details,
		Severity:              alerts.Severity(proposal.Severity),
		Evidence:              evidence,
	}
}

// checkInputsReady requires every input's dataset watermark to be at or after
// the window end, so a run never evaluates an incomplete dataset.
func (runner *Runner) checkInputsReady(ctx context.Context, manifest config.DetectionManifest, windowEnd time.Time) error {
	var behind []string
	for _, input := range manifest.Inputs {
		watermark, err := runner.Store.Watermark(ctx, input.Dataset)
		if errors.Is(err, dataset.ErrUnknownDataset) {
			behind = append(behind, fmt.Sprintf("%s watermark unset", input.Dataset))
			continue
		}
		if err != nil {
			return fmt.Errorf("read the watermark of input dataset %q: %w", input.Dataset, err)
		}
		if watermark.DatasetWatermark.Before(windowEnd) {
			behind = append(behind, fmt.Sprintf("%s watermark %s",
				input.Dataset, formatWatermark(watermark.DatasetWatermark)))
		}
	}
	if len(behind) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s is before window end %s",
		ErrInputNotReady, strings.Join(behind, ", "), formatInstant(windowEnd))
}

// reserveRun takes the window lock and returns the next revision. Both the
// normal run and the apply-failure record reserve through it. A NoWait run
// bounds its lock wait to persistenceTimeout instead of omitting the timeout,
// so it cannot outlive the caller's HTTP write deadline.
func reserveRun(transaction *gorm.DB, manifest config.DetectionManifest,
	windowStart, windowEnd time.Time, allowance time.Duration, noWait bool) (int, error) {
	lockTimeout := allowance
	if noWait {
		lockTimeout = persistenceTimeout
	}
	err := transaction.Exec(fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", lockTimeout.Milliseconds())).Error
	if err != nil {
		return 0, fmt.Errorf("set the run lock wait: %w", err)
	}
	if err := lockWindow(transaction, manifest.ID, windowStart, windowEnd, noWait); err != nil {
		return 0, err
	}
	return nextRevision(transaction, manifest.ID, windowStart, windowEnd)
}

// windowLockKey is the advisory-lock key of one detection window.
func windowLockKey(detectionID string, windowStart, windowEnd time.Time) string {
	return detectionID + "|" + windowStart.UTC().Format(time.RFC3339Nano) + "|" + windowEnd.UTC().Format(time.RFC3339Nano)
}

// lockWindow serialises concurrent runs of one detection window. The lock
// lasts for the run's transaction, so the next run waits and then reads the
// revision this one committed. With noWait it fails at once instead of waiting.
func lockWindow(transaction *gorm.DB, detectionID string, windowStart, windowEnd time.Time, noWait bool) error {
	key := windowLockKey(detectionID, windowStart, windowEnd)
	window := fmt.Sprintf("detection %q window [%s, %s)",
		detectionID, formatInstant(windowStart), formatInstant(windowEnd))
	if noWait {
		var acquired bool
		err := transaction.Raw("SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0))", key).Scan(&acquired).Error
		if err != nil {
			return fmt.Errorf("lock %s: %w", window, err)
		}
		if !acquired {
			return fmt.Errorf("%w: %s", ErrRunInProgress, window)
		}
		return nil
	}
	err := transaction.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", key).Error
	if err != nil {
		return fmt.Errorf("lock %s: %w", window, err)
	}
	return nil
}

// nextRevision is one more than the last revision of this detection window.
// It runs in the run's transaction, under the window lock.
func nextRevision(transaction *gorm.DB, detectionID string, windowStart, windowEnd time.Time) (int, error) {
	var current int
	row := transaction.
		Model(&runRow{}).
		Select("COALESCE(MAX(revision), 0)").
		Where("detection_id = ? AND window_start = ? AND window_end = ?", detectionID, windowStart, windowEnd).
		Row()
	if err := row.Scan(&current); err != nil {
		return 0, fmt.Errorf("read the revision of detection %q window [%s, %s): %w",
			detectionID, formatInstant(windowStart), formatInstant(windowEnd), err)
	}
	return current + 1, nil
}

func formatInstant(value time.Time) string {
	return value.UTC().Format(time.RFC3339)
}

// IsRunning reports whether this runner is evaluating a window of the
// detection right now.
// shortcut: active runs are tracked per process; multi-replica reads can miss
// a run started by another replica until run rows record starts.
func (runner *Runner) IsRunning(detectionID string) bool {
	if runner == nil {
		return false
	}
	runner.activeMutex.Lock()
	defer runner.activeMutex.Unlock()
	return runner.active[detectionID] > 0
}

func (runner *Runner) beginRun(detectionID string) {
	runner.activeMutex.Lock()
	defer runner.activeMutex.Unlock()
	if runner.active == nil {
		runner.active = make(map[string]int)
	}
	runner.active[detectionID]++
}

func (runner *Runner) endRun(detectionID string) {
	runner.activeMutex.Lock()
	defer runner.activeMutex.Unlock()
	if runner.active[detectionID] <= 1 {
		delete(runner.active, detectionID)
		return
	}
	runner.active[detectionID]--
}

// RunBound is the longest a NoWait run can take: the evaluation budget plus
// the persistence allowance. The API compares it with the write timeout.
func RunBound(manifest config.DetectionManifest) time.Duration {
	return time.Duration(manifest.Budgets.Timeout) + persistenceTimeout
}

// LastRuns returns the newest run of each detection, keyed by detection id.
// A lateral probe per id walks index detection_runs_detection_started once for
// each requested detection; DISTINCT ON would read every run row.
func LastRuns(ctx context.Context, db *gorm.DB, detectionIDs []string) (map[string]RunSummary, error) {
	summaries := make(map[string]RunSummary, len(detectionIDs))
	if len(detectionIDs) == 0 {
		return summaries, nil
	}

	array, arguments := database.TextArray(detectionIDs)
	var rows []runSummaryRow
	err := db.WithContext(ctx).Raw(`
		SELECT runs.* FROM unnest(`+array+`) AS ids(detection_id)
		CROSS JOIN LATERAL (
			SELECT id, detection_id, status, mode, trigger, proposals, started_at, finished_at,
			       greatest(0, (extract(epoch FROM finished_at - started_at) * 1000)::bigint) AS duration_ms
			FROM detection_runs
			WHERE detection_runs.detection_id = ids.detection_id
			ORDER BY started_at DESC, id DESC
			LIMIT 1
		) AS runs`, arguments...).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("read the last run of %d detections: %w", len(detectionIDs), err)
	}

	for _, row := range rows {
		summaries[row.DetectionID] = RunSummary{
			ID:         row.ID,
			Status:     RunStatus(row.Status),
			Mode:       RunMode(row.Mode),
			Trigger:    Trigger(row.Trigger),
			Proposals:  row.Proposals,
			DurationMs: row.DurationMs,
			StartedAt:  row.StartedAt.UTC(),
			FinishedAt: row.FinishedAt.UTC(),
		}
	}
	return summaries, nil
}

// ScheduledProgress returns where each detection's scheduled windows stand,
// keyed by detection id. Manual runs never count, and a detection without a
// finished scheduled window or a failed attempt is absent.
func ScheduledProgress(ctx context.Context, db *gorm.DB, detectionIDs []string) (map[string]Progress, error) {
	progress := make(map[string]Progress, len(detectionIDs))
	if len(detectionIDs) == 0 {
		return progress, nil
	}

	// Ordering by started_at is enough because the loop runs one detection's
	// scheduled rows oldest window first, so a later start is a later window
	// (design D4). Shutdown-interrupted runs are neither failures nor retry
	// anchors: the window is retried on restart.
	array, arguments := database.TextArray(detectionIDs)
	arguments = append(arguments, SkipReasonFailedAttempts, SkipReasonRetention,
		SkipReasonFailedAttempts, SkipReasonRetention, ErrServerShutdown.Error())
	var rows []progressRow
	err := db.WithContext(ctx).Raw(`
		SELECT ids.detection_id, done.window_end AS last_done,
		       pending.window_end AS pending_end, coalesce(pending.failures, 0) AS failures,
		       pending.last_failed_at
		FROM unnest(`+array+`) AS ids(detection_id)
		LEFT JOIN LATERAL (
			SELECT window_end, started_at FROM detection_runs
			WHERE detection_id = ids.detection_id AND trigger = 'SCHEDULED'
			  AND (status = 'OK' OR error IN (?, ?))
			ORDER BY started_at DESC, id DESC LIMIT 1
		) AS done ON true
		LEFT JOIN LATERAL (
			SELECT window_end, count(*) AS failures, max(finished_at) AS last_failed_at
			FROM detection_runs
			WHERE detection_id = ids.detection_id AND trigger = 'SCHEDULED'
			  AND status <> 'OK' AND error IS DISTINCT FROM ? AND error IS DISTINCT FROM ?
			  AND error IS DISTINCT FROM ?
			  AND (done.started_at IS NULL OR started_at > done.started_at)
			GROUP BY window_end ORDER BY window_end LIMIT 1
		) AS pending ON true`, arguments...).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("read the scheduled progress of %d detections: %w", len(detectionIDs), err)
	}

	for _, row := range rows {
		var entry Progress
		if row.LastDone != nil {
			entry.LastDone = *row.LastDone
		}
		if row.PendingEnd != nil {
			entry.PendingEnd = *row.PendingEnd
		}
		if row.LastFailedAt != nil {
			entry.LastFailedAt = *row.LastFailedAt
		}
		entry.Failures = row.Failures
		if entry.LastDone.IsZero() && entry.PendingEnd.IsZero() {
			continue
		}
		progress[row.DetectionID] = entry
	}
	return progress, nil
}

func formatWatermark(value time.Time) string {
	if value.IsZero() {
		return "unset"
	}
	return formatInstant(value)
}

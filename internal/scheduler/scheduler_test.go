package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/fetcher"
	"github.com/RabbITCybErSeC/simple-siem/internal/pipeline"
	"gorm.io/gorm"
)

const (
	schedulerPipelineID = "auth-events"
	schedulerDataset    = "auth_events"
	// schedulerTestMapping converts one fetch-time field, so a pipeline run
	// needs no realistic source payload.
	schedulerTestMapping = `id: auth
version: 1
match:
  - field: event.category
    equals: authentication
constants:
  class_uid: 0
  activity_id: 0
  severity_id: 1
  metadata.product.vendor_name: TestVendor
  metadata.product.name: Test
fields:
  - to: time
    from: ["@timestamp"]
`
)

func writeSchedulerFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create directory for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// schedulerFiles is one valid Phase 1 pipeline scheduled every 5 minutes and
// writing the detection input dataset.
func schedulerFiles(t *testing.T) config.Files {
	t.Helper()
	directory := t.TempDir()
	writeSchedulerFile(t, filepath.Join(directory, "mappings", "auth.yaml"), schedulerTestMapping)
	retention := config.Duration(24 * time.Hour)
	lateness := config.Duration(0)
	return config.Files{
		Directory: directory,
		System: config.System{
			Version: "0.1",
			Stores: config.Stores{DatasetCache: config.DatasetCacheStore{
				Type:                   "postgres",
				DefaultRetention:       retention,
				DefaultAllowedLateness: lateness,
			}},
			Runner: config.RunnerSettings{BatchSize: 5000, MaxQuarantineRatio: 0.10},
		},
		Fetchers: map[string]config.FetcherInstance{
			"elastic-dev": {
				ID:   "elastic-dev",
				Type: "elasticsearch",
				Defaults: config.FetcherDefaults{
					TimeField:      "@timestamp",
					FetchTimeField: "event.ingested",
				},
			},
		},
		QueryTemplates: map[string]config.QueryTemplate{
			"auth-events": {
				ID:          "auth-events",
				FetcherType: "elasticsearch",
				Version:     "0.1.0",
				Parameters:  map[string]config.TemplateParameter{},
				RawQuery:    map[string]any{"query": map[string]any{"match_all": map[string]any{}}},
			},
		},
		Pipelines: []config.Pipeline{{
			ID:      schedulerPipelineID,
			Version: "0.1.0",
			Schedule: config.Schedule{
				Every:       config.Duration(5 * time.Minute),
				Timeout:     config.Duration(10 * time.Second),
				IngestDelay: config.Duration(time.Minute),
				Overlap:     config.Duration(time.Minute),
				MaxCatchUp:  config.Duration(6 * time.Hour),
			},
			Fetchers: []config.FetcherStep{{
				ID:  "auth",
				Ref: "elastic-dev",
				Inputs: map[string]config.Input{
					"index":          {Literal: "auth-*"},
					"query_template": {Literal: "auth-events"},
				},
			}},
			Processors: []config.Processor{{
				ID:       "to-ocsf",
				Type:     "converter",
				From:     "auth.records",
				Mappings: []string{"mappings/auth.yaml"},
				Output:   "ocsf.auth_events",
			}},
			Outputs: map[string]config.Output{
				schedulerDataset: {
					From:            "ocsf.auth_events",
					Retention:       &retention,
					AllowedLateness: &lateness,
				},
			},
		}},
	}
}

// fakeFetcher fails, blocks, and counts concurrent fetches as a test asks.
type fakeFetcher struct {
	entered chan struct{}
	release chan struct{}

	releaseOnce sync.Once
	mutex       sync.Mutex
	calls       int
	running     int
	maximum     int
	failures    int
	block       bool
}

func newFakeFetcher(capacity int) *fakeFetcher {
	return &fakeFetcher{
		entered: make(chan struct{}, capacity),
		release: make(chan struct{}),
	}
}

func (fake *fakeFetcher) Fetch(ctx context.Context, _ fetcher.FetchRequest,
	_ func([]fetcher.SourceRecord) error) (fetcher.FetchStatus, error) {
	fake.mutex.Lock()
	fake.calls++
	call := fake.calls
	fake.running++
	if fake.running > fake.maximum {
		fake.maximum = fake.running
	}
	fail := call <= fake.failures
	block := fake.block
	fake.mutex.Unlock()
	defer func() {
		fake.mutex.Lock()
		fake.running--
		fake.mutex.Unlock()
	}()

	fake.entered <- struct{}{}
	if block {
		select {
		case <-fake.release:
		case <-ctx.Done():
			return canceledFetchStatus(ctx.Err()), ctx.Err()
		}
	}
	if fail {
		return failedFetchStatus(), errors.New("the test fetcher failed")
	}
	return fetcher.FetchStatus{Status: fetcher.StatusOK}, nil
}

func (fake *fakeFetcher) releaseAll() {
	fake.releaseOnce.Do(func() { close(fake.release) })
}

func (fake *fakeFetcher) maximumConcurrency() int {
	fake.mutex.Lock()
	defer fake.mutex.Unlock()
	return fake.maximum
}

func failedFetchStatus() fetcher.FetchStatus {
	return fetcher.FetchStatus{
		Status: fetcher.StatusFailed,
		Errors: []fetcher.FetchError{{
			Code:    fetcher.ErrorCodeBackendUnavailable,
			Message: "the test fetcher failed",
		}},
	}
}

func canceledFetchStatus(err error) fetcher.FetchStatus {
	return fetcher.FetchStatus{
		Status: fetcher.StatusFailed,
		Errors: []fetcher.FetchError{{Code: fetcher.ErrorCodeCanceled, Message: err.Error()}},
	}
}

// schedulerFixture is one loop with a test database, configuration, and fake
// fetcher.
type schedulerFixture struct {
	database   *gorm.DB
	files      config.Files
	registry   detection.Registry
	store      *dataset.PostgresStore
	fetcher    *fakeFetcher
	pipelines  *pipeline.Runner
	detections *detection.Runner
	loop       *Loop
}

func newSchedulerFixture(t *testing.T, registrations []detection.Registration,
	configure ...func(*config.Files)) *schedulerFixture {
	t.Helper()
	database := databasetest.New(t)
	files := schedulerFiles(t)
	for _, change := range configure {
		change(&files)
	}
	registry, err := detection.ValidateRegistrations(registrations, files)
	if err != nil {
		t.Fatalf("ValidateRegistrations() error = %v", err)
	}
	fixture := &schedulerFixture{
		database: database,
		files:    files,
		registry: registry,
		store:    dataset.NewPostgresStore(database),
		fetcher:  newFakeFetcher(16),
	}
	fixture.pipelines = &pipeline.Runner{
		Files:    files,
		Database: database,
		Store:    fixture.store,
		NewFetcher: func(config.FetcherInstance) (fetcher.Fetcher, error) {
			return fixture.fetcher, nil
		},
		Logger: slog.New(slog.DiscardHandler),
	}
	fixture.detections = &detection.Runner{
		Database: database,
		Store:    fixture.store,
		Registry: registry,
		Logger:   slog.New(slog.DiscardHandler),
	}
	fixture.loop = fixture.newLoop(t)
	return fixture
}

// newLoop builds another replica on the fixture's database and runners.
func (fixture *schedulerFixture) newLoop(t *testing.T) *Loop {
	t.Helper()
	loop := New(Dependencies{
		Database:   fixture.database,
		Files:      fixture.files,
		Registry:   fixture.registry,
		Store:      fixture.store,
		Pipelines:  fixture.pipelines,
		Detections: fixture.detections,
		Logger:     slog.New(slog.DiscardHandler),
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = loop.Shutdown(ctx)
	})
	return loop
}

func (fixture *schedulerFixture) registerDataset(t *testing.T, name string, retention time.Duration,
	watermark time.Time) {
	t.Helper()
	ctx := context.Background()
	err := fixture.database.Transaction(func(transaction *gorm.DB) error {
		return fixture.store.RegisterDataset(ctx, transaction, dataset.Dataset{
			Name:            name,
			PipelineID:      schedulerPipelineID,
			Retention:       retention,
			AllowedLateness: 0,
		})
	})
	if err != nil {
		t.Fatalf("register dataset %q: %v", name, err)
	}
	if watermark.IsZero() {
		return
	}
	err = fixture.database.Transaction(func(transaction *gorm.DB) error {
		return fixture.store.WriteBatch(ctx, transaction, name, dataset.Batch{
			RunID:          "test-seed",
			FetchWatermark: watermark,
		})
	})
	if err != nil {
		t.Fatalf("advance the watermark of dataset %q: %v", name, err)
	}
}

func (fixture *schedulerFixture) registerPipelineDatasets(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, configured := range fixture.files.Pipelines {
		for datasetName, output := range configured.Outputs {
			retention, lateness := pipeline.OutputDurations(fixture.files, output)
			err := fixture.database.Transaction(func(transaction *gorm.DB) error {
				return fixture.store.RegisterDataset(ctx, transaction, dataset.Dataset{
					Name:            datasetName,
					PipelineID:      configured.ID,
					Retention:       retention,
					AllowedLateness: lateness,
				})
			})
			if err != nil {
				t.Fatalf("register dataset %q of pipeline %q: %v", datasetName, configured.ID, err)
			}
		}
	}
}

func (fixture *schedulerFixture) tick(t *testing.T) {
	t.Helper()
	if err := fixture.loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick() error = %v", err)
	}
}

// waitForWork waits until every item the loop started has returned.
func (fixture *schedulerFixture) waitForWork() {
	fixture.loop.waiter.Wait()
}

func (fixture *schedulerFixture) shutdown(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := fixture.loop.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown() error = %v", err)
	}
}

// completeMaintenance records today's completion, so maintenance takes no slot
// in a test that measures the other work items.
func completeMaintenance(t *testing.T, database *gorm.DB) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO audit_events (event_name, event_category, event_outcome,
		                          actor_type, target_type, target_id, action)
		VALUES ('simple_siem.maintenance.completed', 'MAINTENANCE', 'SUCCESS',
		        'SYSTEM', 'MAINTENANCE', 'daily', 'complete')`).Error
	if err != nil {
		t.Fatalf("record the maintenance completion: %v", err)
	}
}

func eventually(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition was not met within 10s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForFetches(t *testing.T, fake *fakeFetcher, want int) {
	t.Helper()
	for fetched := 0; fetched < want; fetched++ {
		select {
		case <-fake.entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("fetcher was entered %d times, want %d", fetched, want)
		}
	}
}

func countPipelineRuns(t *testing.T, database *gorm.DB) int {
	t.Helper()
	var count int
	if err := database.Raw("SELECT count(*) FROM pipeline_runs").Scan(&count).Error; err != nil {
		t.Fatalf("count pipeline runs: %v", err)
	}
	return count
}

func waitForPipelineStatus(t *testing.T, database *gorm.DB, status pipeline.RunStatus) {
	t.Helper()
	eventually(t, func() bool {
		var count int
		err := database.Raw("SELECT count(*) FROM pipeline_runs WHERE status = ?", string(status)).
			Scan(&count).Error
		if err != nil {
			t.Fatalf("count pipeline runs with status %q: %v", status, err)
		}
		return count > 0
	})
}

func insertPipelineRun(t *testing.T, database *gorm.DB, pipelineID string, status pipeline.RunStatus,
	trigger pipeline.Trigger, startedAt time.Time) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO pipeline_runs (pipeline_id, dataset, status, trigger, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?)
		RETURNING id::text`,
		pipelineID, schedulerDataset, string(status), string(trigger), startedAt,
		startedAt.Add(time.Minute)).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert a pipeline run: %v", err)
	}
	return id
}

func backdatePipelineRuns(t *testing.T, database *gorm.DB) {
	t.Helper()
	err := database.Exec("UPDATE pipeline_runs SET started_at = started_at - interval '6 minutes'").Error
	if err != nil {
		t.Fatalf("backdate pipeline runs: %v", err)
	}
}

func singlePipelineRun(t *testing.T, database *gorm.DB) (status, trigger string) {
	t.Helper()
	err := database.Raw("SELECT status, trigger FROM pipeline_runs").Row().Scan(&status, &trigger)
	if err != nil {
		t.Fatalf("read the single pipeline run: %v", err)
	}
	return status, trigger
}

const schedulerManifestTemplate = `id: %s
version: 1.0.0
name: %s
severity: HIGH
initialStatus: %s
inputs:
  - dataset: %s
    typeUids: [300201]
window:
  size: 15m
  every: 5m
budgets:
  timeout: 30s
  maxRows: 1000
  maxProposals: 10
  maxEvidencePerProposal: 10
alerting:
  mode: MERGE
  identitySchemaVersion: 1
  identityFields:
    - path: dst_endpoint.hostname
      required: true
  coalesceWindow: 1h
  maxAlertSpan: 2h
`

func schedulerRegistration(t *testing.T, id, status, datasetName string,
	logic detection.Detection) detection.Registration {
	t.Helper()
	manifest := fmt.Sprintf(schedulerManifestTemplate, id, id, status, datasetName)
	return detection.Registration{Manifest: []byte(manifest), Logic: logic}
}

// stubDetection evaluates a window with the function the test supplies.
type stubDetection func(ctx context.Context, window detection.Window) ([]detection.Proposal, error)

func (stub stubDetection) Evaluate(ctx context.Context,
	window detection.Window) ([]detection.Proposal, error) {
	if stub == nil {
		return nil, nil
	}
	return stub(ctx, window)
}

// detectionRunSpec describes one detection_runs row a test inserts directly.
type detectionRunSpec struct {
	detectionID string
	status      detection.RunStatus
	trigger     detection.Trigger
	windowStart time.Time
	windowEnd   time.Time
	startedAt   time.Time
	revision    int
	errorText   string
}

func insertDetectionRun(t *testing.T, database *gorm.DB, spec detectionRunSpec) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO detection_runs (detection_id, detection_version, status,
		                            window_start, window_end, revision, rows_read,
		                            proposals, mode, trigger, error, started_at, finished_at)
		VALUES (?, '1.0.0', ?, ?, ?, ?, 0, 0, 'SHADOW', ?, ?, ?, ?)
		RETURNING id::text`,
		spec.detectionID, string(spec.status), spec.windowStart, spec.windowEnd, spec.revision,
		string(spec.trigger), dataset.OptionalText(spec.errorText), spec.startedAt,
		spec.startedAt.Add(time.Second)).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert a detection run: %v", err)
	}
	return id
}

type detectionRunRow struct {
	ID          string    `gorm:"column:id"`
	Status      string    `gorm:"column:status"`
	Mode        string    `gorm:"column:mode"`
	Trigger     string    `gorm:"column:trigger"`
	WindowStart time.Time `gorm:"column:window_start"`
	WindowEnd   time.Time `gorm:"column:window_end"`
	Revision    int       `gorm:"column:revision"`
	Error       *string   `gorm:"column:error"`
	StartedAt   time.Time `gorm:"column:started_at"`
}

func loadDetectionRuns(t *testing.T, database *gorm.DB, detectionID string) []detectionRunRow {
	t.Helper()
	var runs []detectionRunRow
	err := database.Raw(`
		SELECT id, status, mode, trigger, window_start, window_end, revision, error, started_at
		FROM detection_runs
		WHERE detection_id = ?
		ORDER BY started_at, id`, detectionID).Scan(&runs).Error
	if err != nil {
		t.Fatalf("load detection runs of %q: %v", detectionID, err)
	}
	return runs
}

func countDetectionRuns(t *testing.T, database *gorm.DB, detectionID string) int {
	t.Helper()
	var count int
	err := database.Raw("SELECT count(*) FROM detection_runs WHERE detection_id = ?", detectionID).
		Scan(&count).Error
	if err != nil {
		t.Fatalf("count detection runs of %q: %v", detectionID, err)
	}
	return count
}

func countSkipAuditEvents(t *testing.T, database *gorm.DB, detectionID string) int {
	t.Helper()
	var count int
	err := database.Raw(`
		SELECT count(*) FROM audit_events
		WHERE event_name = 'simple_siem.detection.window_skipped' AND target_id = ?`,
		detectionID).Scan(&count).Error
	if err != nil {
		t.Fatalf("count skip audit events of %q: %v", detectionID, err)
	}
	return count
}

func countSkipRecords(t *testing.T, database *gorm.DB, detectionID, reason string) int {
	t.Helper()
	var count int
	err := database.Raw(
		"SELECT count(*) FROM detection_runs WHERE detection_id = ? AND error = ?",
		detectionID, reason).Scan(&count).Error
	if err != nil {
		t.Fatalf("count skip records of %q: %v", detectionID, err)
	}
	return count
}

// detectionAnchor is a whole 5-minute boundary a few hours before the
// database clock, so every scheduled window end is in the past.
func detectionAnchor() time.Time {
	return time.Now().UTC().Truncate(5 * time.Minute).Add(-3 * time.Hour)
}

// addExtraScheduledPipelines appends count more due pipelines with distinct ids
// and datasets, so a test can fill every slot.
func addExtraScheduledPipelines(count int) func(*config.Files) {
	return func(files *config.Files) {
		base := files.Pipelines[0]
		for index := 0; index < count; index++ {
			pipelineID := fmt.Sprintf("extra-%d", index)
			datasetName := fmt.Sprintf("extra_%d", index)
			extra := base
			extra.ID = pipelineID
			extra.Fetchers = []config.FetcherStep{{
				ID:  pipelineID + "-auth",
				Ref: base.Fetchers[0].Ref,
				Inputs: map[string]config.Input{
					"index":          {Literal: "extra-*"},
					"query_template": {Literal: "auth-events"},
				},
			}}
			extra.Processors = []config.Processor{{
				ID:       pipelineID + "-to-ocsf",
				Type:     "converter",
				From:     pipelineID + "-auth.records",
				Mappings: base.Processors[0].Mappings,
				Output:   "ocsf." + datasetName,
			}}
			output := base.Outputs[schedulerDataset]
			output.From = "ocsf." + datasetName
			extra.Outputs = map[string]config.Output{datasetName: output}
			files.Pipelines = append(files.Pipelines, extra)
		}
	}
}

func TestLoopSchedulesDetectionWindows(t *testing.T) {
	t.Run("runs the due windows oldest first", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-order", "SHADOW", schedulerDataset, stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(30*time.Minute))
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-order",
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-time.Hour),
			revision:    1,
		})
		fixture.tick(t)
		fixture.waitForWork()

		runs := loadDetectionRuns(t, fixture.database, "detection-order")
		if len(runs) != 7 {
			t.Fatalf("detection runs = %d, want the history row and 6 new windows", len(runs))
		}
		for index, run := range runs[1:] {
			wantEnd := anchor.Add(time.Duration(index+1) * 5 * time.Minute)
			if !run.WindowEnd.Equal(wantEnd) {
				t.Errorf("run %d window end = %s, want %s", index, run.WindowEnd, wantEnd)
			}
			if run.Status != string(detection.RunStatusOK) ||
				run.Trigger != string(detection.TriggerScheduled) ||
				run.Mode != string(detection.RunModeShadow) {
				t.Errorf("run %d = %+v, want OK/SCHEDULED/SHADOW", index, run)
			}
		}
	})

	t.Run("rounds the first window down to every", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-first", "SHADOW", schedulerDataset, stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(2*time.Minute))
		fixture.tick(t)
		fixture.waitForWork()

		runs := loadDetectionRuns(t, fixture.database, "detection-first")
		if len(runs) != 1 {
			t.Fatalf("detection runs = %d, want 1", len(runs))
		}
		if !runs[0].WindowEnd.Equal(anchor) {
			t.Errorf("first window end = %s, want the rounded-down watermark %s", runs[0].WindowEnd, anchor)
		}
	})

	t.Run("waits while the input is behind", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-behind", "SHADOW", schedulerDataset, stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(2*time.Minute))
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-behind",
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-time.Hour),
			revision:    1,
		})
		fixture.tick(t)
		fixture.waitForWork()

		if count := countDetectionRuns(t, fixture.database, "detection-behind"); count != 1 {
			t.Errorf("detection runs = %d, want the history row only", count)
		}
	})

	t.Run("runs at most twelve windows per tick", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-cap", "SHADOW", schedulerDataset, stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(100*time.Minute))
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-cap",
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-time.Hour),
			revision:    1,
		})
		fixture.tick(t)
		fixture.waitForWork()

		runs := loadDetectionRuns(t, fixture.database, "detection-cap")
		if len(runs) != 1+maxWindowsPerTick {
			t.Fatalf("detection runs = %d, want the history row and %d windows",
				len(runs), maxWindowsPerTick)
		}
		wantEnd := anchor.Add(maxWindowsPerTick * 5 * time.Minute)
		if !runs[len(runs)-1].WindowEnd.Equal(wantEnd) {
			t.Errorf("last window end = %s, want %s", runs[len(runs)-1].WindowEnd, wantEnd)
		}
	})

	t.Run("skips inactive, disabled, and missing detections", func(t *testing.T) {
		anchor := detectionAnchor()
		registrations := []detection.Registration{
			schedulerRegistration(t, "detection-inactive", "SHADOW", "unwritten_events", stubDetection(nil)),
			schedulerRegistration(t, "detection-disabled", "DISABLED", schedulerDataset, stubDetection(nil)),
			schedulerRegistration(t, "detection-missing", "SHADOW", schedulerDataset, stubDetection(nil)),
			schedulerRegistration(t, "detection-active", "SHADOW", schedulerDataset, stubDetection(nil)),
		}
		fixture := newSchedulerFixture(t, registrations)
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
		err := fixture.database.Exec(`
			INSERT INTO detection_runtime (detection_id, status) VALUES (?, ?), (?, ?)`,
			"detection-disabled", "DISABLED", "detection-missing", "MISSING").Error
		if err != nil {
			t.Fatalf("set the detection statuses: %v", err)
		}
		fixture.tick(t)
		fixture.waitForWork()

		for _, detectionID := range []string{"detection-inactive", "detection-disabled", "detection-missing"} {
			if count := countDetectionRuns(t, fixture.database, detectionID); count != 0 {
				t.Errorf("detection runs of %q = %d, want 0", detectionID, count)
			}
		}
		if count := countDetectionRuns(t, fixture.database, "detection-active"); count != 1 {
			t.Errorf("detection runs of the active detection = %d, want 1", count)
		}
	})

	t.Run("a manual run does not move the schedule", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-manual", "SHADOW", schedulerDataset, stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-manual",
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerManual,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-30 * time.Minute),
			revision:    1,
		})
		fixture.tick(t)
		fixture.waitForWork()

		runs := loadDetectionRuns(t, fixture.database, "detection-manual")
		if len(runs) != 2 {
			t.Fatalf("detection runs = %d, want the manual row and the scheduled one", len(runs))
		}
		scheduled := runs[1]
		if !scheduled.WindowEnd.Equal(anchor) || scheduled.Revision != 2 ||
			scheduled.Trigger != string(detection.TriggerScheduled) {
			t.Errorf("scheduled run = %+v, want window end %s revision 2", scheduled, anchor)
		}
	})
}

func TestLoopSkipsAFailedDetectionWindow(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-failed-window", "SHADOW", schedulerDataset, stubDetection(nil))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(10*time.Minute))
	insertDetectionRun(t, fixture.database, detectionRunSpec{
		detectionID: "detection-failed-window",
		status:      detection.RunStatusOK,
		trigger:     detection.TriggerScheduled,
		windowStart: anchor.Add(-15 * time.Minute),
		windowEnd:   anchor,
		startedAt:   anchor.Add(-time.Hour),
		revision:    1,
	})
	failedWindowStart := anchor.Add(-10 * time.Minute)
	failedWindowEnd := anchor.Add(5 * time.Minute)
	for revision := 1; revision <= 3; revision++ {
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-failed-window",
			status:      detection.RunStatusFailed,
			trigger:     detection.TriggerScheduled,
			windowStart: failedWindowStart,
			windowEnd:   failedWindowEnd,
			startedAt:   anchor.Add(-30*time.Minute + time.Duration(revision)*time.Minute),
			revision:    revision,
			errorText:   "evaluation failed",
		})
	}

	fixture.tick(t)
	fixture.waitForWork()

	runs := loadDetectionRuns(t, fixture.database, "detection-failed-window")
	if len(runs) != 6 {
		t.Fatalf("detection runs = %d, want the history, three attempts, the skip record, and the next window", len(runs))
	}
	var skip *detectionRunRow
	for index := range runs {
		if runs[index].Error != nil && *runs[index].Error == detection.SkipReasonFailedAttempts {
			skip = &runs[index]
		}
	}
	if skip == nil {
		t.Fatalf("no skip record: runs = %+v", runs)
	}
	if skip.Status != string(detection.RunStatusFailed) ||
		skip.Trigger != string(detection.TriggerScheduled) ||
		skip.Revision != 4 || !skip.WindowEnd.Equal(failedWindowEnd) {
		t.Errorf("skip record = %+v, want FAILED/SCHEDULED revision 4 for window end %s",
			skip, failedWindowEnd)
	}
	var nextRan bool
	for _, run := range runs {
		if run.Status == string(detection.RunStatusOK) &&
			run.Trigger == string(detection.TriggerScheduled) &&
			run.WindowEnd.Equal(anchor.Add(10*time.Minute)) {
			nextRan = true
		}
	}
	if !nextRan {
		t.Error("the window after the skip record did not run in the same tick")
	}
	if count := countSkipAuditEvents(t, fixture.database, "detection-failed-window"); count != 1 {
		t.Errorf("skip audit events = %d, want 1", count)
	}

	fixture.tick(t)
	fixture.waitForWork()
	if count := countSkipRecords(t, fixture.database, "detection-failed-window",
		detection.SkipReasonFailedAttempts); count != 1 {
		t.Errorf("skip records after a further tick = %d, want the one record", count)
	}
}

// Retries wait 1m after the 1st failure and 5m after the 2nd; once the 3rd
// failure hits maxFailedAttempts, the window is skipped on the next tick
// without waiting for another backoff.
func TestLoopBacksOffDetectionRetries(t *testing.T) {
	t.Run("waits 1m after first failure", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-backoff-1", "SHADOW", schedulerDataset,
			stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(10*time.Minute))
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-backoff-1",
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-time.Hour),
			revision:    1,
		})
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-backoff-1",
			status:      detection.RunStatusFailed,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-10 * time.Minute),
			windowEnd:   anchor.Add(5 * time.Minute),
			startedAt:   time.Now().UTC().Add(-30 * time.Second),
			revision:    1,
			errorText:   "evaluation failed",
		})

		fixture.tick(t)
		fixture.waitForWork()
		if count := countDetectionRuns(t, fixture.database, "detection-backoff-1"); count != 2 {
			t.Errorf("detection runs during 1st backoff = %d, want 2", count)
		}
	})

	t.Run("waits 5m after second failure", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-backoff-2", "SHADOW", schedulerDataset,
			stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(10*time.Minute))
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-backoff-2",
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-time.Hour),
			revision:    1,
		})
		now := time.Now().UTC()
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-backoff-2",
			status:      detection.RunStatusFailed,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-10 * time.Minute),
			windowEnd:   anchor.Add(5 * time.Minute),
			startedAt:   now.Add(-6 * time.Minute),
			revision:    1,
			errorText:   "evaluation failed",
		})
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-backoff-2",
			status:      detection.RunStatusFailed,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-10 * time.Minute),
			windowEnd:   anchor.Add(5 * time.Minute),
			startedAt:   now.Add(-3 * time.Minute),
			revision:    2,
			errorText:   "evaluation failed",
		})

		fixture.tick(t)
		fixture.waitForWork()
		if count := countDetectionRuns(t, fixture.database, "detection-backoff-2"); count != 3 {
			t.Errorf("detection runs during 2nd backoff = %d, want 3", count)
		}
	})

	t.Run("skips immediately after third failure", func(t *testing.T) {
		anchor := detectionAnchor()
		registration := schedulerRegistration(t, "detection-backoff-3", "SHADOW", schedulerDataset,
			stubDetection(nil))
		fixture := newSchedulerFixture(t, []detection.Registration{registration})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(10*time.Minute))
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: "detection-backoff-3",
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-time.Hour),
			revision:    1,
		})
		now := time.Now().UTC()
		for revision := 1; revision <= maxFailedAttempts; revision++ {
			insertDetectionRun(t, fixture.database, detectionRunSpec{
				detectionID: "detection-backoff-3",
				status:      detection.RunStatusFailed,
				trigger:     detection.TriggerScheduled,
				windowStart: anchor.Add(-10 * time.Minute),
				windowEnd:   anchor.Add(5 * time.Minute),
				startedAt:   now.Add(-time.Duration(maxFailedAttempts-revision+1) * 10 * time.Second),
				revision:    revision,
				errorText:   "evaluation failed",
			})
		}

		fixture.tick(t)
		fixture.waitForWork()
		if count := countSkipRecords(t, fixture.database, "detection-backoff-3",
			detection.SkipReasonFailedAttempts); count != 1 {
			t.Errorf("skip records after 3rd failure = %d, want 1", count)
		}
		if count := countDetectionRuns(t, fixture.database, "detection-backoff-3"); count != 6 {
			t.Errorf("detection runs = %d, want history, three attempts, skip record, and next window", count)
		}
	})
}

// A shutdown-canceled scheduled run is not a failed attempt: the window is
// retried on restart and does not count toward the three-attempt skip.
func TestLoopRecordsShutdownInterruptedDetection(t *testing.T) {
	anchor := detectionAnchor()
	entered := make(chan struct{})
	registration := schedulerRegistration(t, "detection-shutdown-cause", "SHADOW", schedulerDataset,
		stubDetection(func(ctx context.Context, _ detection.Window) ([]detection.Proposal, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
	fixture.tick(t)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the detection window did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := fixture.loop.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown() error = %v, want context.DeadlineExceeded", err)
	}

	runs := loadDetectionRuns(t, fixture.database, "detection-shutdown-cause")
	if len(runs) != 1 {
		t.Fatalf("detection runs after shutdown = %+v, want one row", runs)
	}
	if runs[0].Status != string(detection.RunStatusFailed) ||
		runs[0].Error == nil || *runs[0].Error != "interrupted by server shutdown" {
		t.Errorf("shutdown run = %+v, want FAILED with %q",
			runs[0], "interrupted by server shutdown")
	}
	progress, err := detection.ScheduledProgress(context.Background(), fixture.database,
		[]string{"detection-shutdown-cause"})
	if err != nil {
		t.Fatalf("ScheduledProgress() error = %v", err)
	}
	if failures := progress["detection-shutdown-cause"].Failures; failures != 0 {
		t.Errorf("ScheduledProgress() failures = %d, want the shutdown run excluded", failures)
	}
}

func TestLoopSkipsWindowsOlderThanInputRetention(t *testing.T) {
	base := time.Now().UTC().Truncate(5 * time.Minute)
	lastDone := base.Add(-30 * time.Hour)
	registration := schedulerRegistration(t, "detection-retention", "SHADOW", schedulerDataset,
		stubDetection(nil))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	var floorBefore time.Time
	if err := fixture.database.Raw("SELECT now()").Scan(&floorBefore).Error; err != nil {
		t.Fatalf("read the database clock: %v", err)
	}
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, base)
	insertDetectionRun(t, fixture.database, detectionRunSpec{
		detectionID: "detection-retention",
		status:      detection.RunStatusOK,
		trigger:     detection.TriggerScheduled,
		windowStart: lastDone.Add(-15 * time.Minute),
		windowEnd:   lastDone,
		startedAt:   lastDone.Add(-time.Hour),
		revision:    1,
	})

	fixture.tick(t)
	fixture.waitForWork()

	if count := countSkipRecords(t, fixture.database, "detection-retention",
		detection.SkipReasonRetention); count != 1 {
		t.Fatalf("retention skip records = %d, want 1", count)
	}
	runs := loadDetectionRuns(t, fixture.database, "detection-retention")
	var skip *detectionRunRow
	for index := range runs {
		run := &runs[index]
		if run.Error != nil && *run.Error == detection.SkipReasonRetention {
			skip = run
		}
	}
	if skip == nil {
		t.Fatalf("no retention skip record: runs = %+v", runs)
	}
	wantStart := lastDone.Add(5*time.Minute - 15*time.Minute)
	if !skip.WindowStart.Equal(wantStart) {
		t.Errorf("skip window start = %s, want the first skipped window's start %s",
			skip.WindowStart, wantStart)
	}
	if skip.Status != string(detection.RunStatusFailed) ||
		skip.Trigger != string(detection.TriggerScheduled) {
		t.Errorf("skip record = %+v, want FAILED/SCHEDULED", skip)
	}
	if span := skip.WindowEnd.Sub(skip.WindowStart); span <= 0 || span%(5*time.Minute) != 0 {
		t.Errorf("skip range [%s, %s) is not a whole number of windows",
			skip.WindowStart, skip.WindowEnd)
	}

	var floorAfter time.Time
	if err := fixture.database.Raw("SELECT now()").Scan(&floorAfter).Error; err != nil {
		t.Fatalf("read the database clock: %v", err)
	}
	floorAfter = floorAfter.Add(-24 * time.Hour)
	if lastStart := skip.WindowEnd.Add(-15 * time.Minute); !lastStart.Before(floorAfter) {
		t.Errorf("last skipped window started at %s, want before the retention floor %s",
			lastStart, floorAfter)
	}

	var firstRun *detectionRunRow
	for index := range runs {
		run := &runs[index]
		if run.StartedAt.After(skip.StartedAt) &&
			run.Trigger == string(detection.TriggerScheduled) &&
			run.Status == string(detection.RunStatusOK) {
			firstRun = run
			break
		}
	}
	if firstRun == nil {
		t.Fatal("no window ran after the retention skip")
	}
	if !firstRun.WindowEnd.Equal(skip.WindowEnd.Add(5 * time.Minute)) {
		t.Errorf("first window after the skip ends at %s, want %s",
			firstRun.WindowEnd, skip.WindowEnd.Add(5*time.Minute))
	}
	floor := floorBefore.Add(-24 * time.Hour)
	if firstRun.WindowStart.Before(floor) {
		t.Errorf("first window after the skip starts at %s, before the retention floor %s",
			firstRun.WindowStart, floor)
	}
	if count := countSkipAuditEvents(t, fixture.database, "detection-retention"); count != 1 {
		t.Errorf("skip audit events = %d, want 1", count)
	}
}

func TestRunDetectionDoesNotRerunAWindowFinishedSinceTheTick(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-fresh", "SHADOW", schedulerDataset,
		stubDetection(nil))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	finishedEnd := anchor.Add(5 * time.Minute)
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, finishedEnd)
	insertDetectionRun(t, fixture.database, detectionRunSpec{
		detectionID: "detection-fresh",
		status:      detection.RunStatusOK,
		trigger:     detection.TriggerScheduled,
		windowStart: finishedEnd.Add(-15 * time.Minute),
		windowEnd:   finishedEnd,
		startedAt:   anchor.Add(-time.Minute),
		revision:    1,
	})

	watermarks := map[string]dataset.Watermark{
		schedulerDataset: {DatasetWatermark: finishedEnd},
	}
	fixture.loop.runDetection(registration, fixture.registry.Manifests["detection-fresh"],
		watermarks, time.Now().UTC(), nil)

	runs := loadDetectionRuns(t, fixture.database, "detection-fresh")
	if len(runs) != 1 {
		t.Fatalf("detection runs = %d, want the window finished since the tick only", len(runs))
	}
	if runs[0].Revision != 1 {
		t.Errorf("run revision = %d, want the finished window's revision 1", runs[0].Revision)
	}
}

func TestLoopIsolatesFailures(t *testing.T) {
	fixture := newSchedulerFixture(t, nil, addExtraScheduledPipelines(1))
	fixture.registerPipelineDatasets(t)
	fixture.fetcher.failures = 1
	fixture.tick(t)
	fixture.waitForWork()

	var rows []struct {
		Status string `gorm:"column:status"`
	}
	if err := fixture.database.Raw("SELECT status FROM pipeline_runs").Scan(&rows).Error; err != nil {
		t.Fatalf("read the pipeline run statuses: %v", err)
	}
	var failed, ok int
	for _, row := range rows {
		switch pipeline.RunStatus(row.Status) {
		case pipeline.StatusFailed:
			failed++
		case pipeline.StatusOK:
			ok++
		}
	}
	if failed != 1 || ok != 1 || len(rows) != 2 {
		t.Fatalf("pipeline run statuses = %+v, want one FAILED and one OK", rows)
	}
	fixture.shutdown(t)
}

func TestLoopSurvivesAPanickingDetection(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-panic", "SHADOW", schedulerDataset,
		stubDetection(func(context.Context, detection.Window) ([]detection.Proposal, error) {
			panic("the detection exploded")
		}))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)

	fixture.tick(t)
	fixture.waitForWork()
	runs := loadDetectionRuns(t, fixture.database, "detection-panic")
	if len(runs) != 1 || runs[0].Status != string(detection.RunStatusFailed) {
		t.Fatalf("detection runs after the panic = %+v, want one FAILED row", runs)
	}

	fixture.tick(t)
	fixture.waitForWork()
	if count := countDetectionRuns(t, fixture.database, "detection-panic"); count != 1 {
		t.Errorf("detection runs inside the retry backoff = %d, want the one failure only", count)
	}
	if err := fixture.database.Exec(
		"UPDATE detection_runs SET started_at = started_at - interval '2 minutes', finished_at = finished_at - interval '2 minutes' WHERE detection_id = ?",
		"detection-panic").Error; err != nil {
		t.Fatalf("backdate the failed run: %v", err)
	}
	fixture.tick(t)
	fixture.waitForWork()
	if count := countDetectionRuns(t, fixture.database, "detection-panic"); count != 2 {
		t.Errorf("detection runs after the backoff = %d, want the panic retried", count)
	}
	fixture.shutdown(t)
}

func TestLoopRunsDetectionWindowsWhileAPipelineBlocks(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-parallel", "SHADOW", schedulerDataset,
		stubDetection(nil))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
	fixture.fetcher.block = true

	fixture.tick(t)
	waitForFetches(t, fixture.fetcher, 1)
	eventually(t, func() bool {
		runs := loadDetectionRuns(t, fixture.database, "detection-parallel")
		return len(runs) == 1 && runs[0].Status == string(detection.RunStatusOK)
	})
	var pipelineStatus string
	err := fixture.database.Raw("SELECT status FROM pipeline_runs").Scan(&pipelineStatus).Error
	if err != nil {
		t.Fatalf("read the pipeline run status: %v", err)
	}
	if pipelineStatus != string(pipeline.StatusRunning) {
		t.Errorf("pipeline run status = %q, want RUNNING while the detection finished", pipelineStatus)
	}

	fixture.fetcher.releaseAll()
	fixture.waitForWork()
	fixture.shutdown(t)
}

func TestLoopCapsConcurrentItems(t *testing.T) {
	fixture := newSchedulerFixture(t, nil, addExtraScheduledPipelines(maxConcurrentWork+1))
	fixture.registerPipelineDatasets(t)
	completeMaintenance(t, fixture.database)
	fixture.fetcher.block = true
	fixture.tick(t)
	waitForFetches(t, fixture.fetcher, maxConcurrentWork)

	select {
	case <-fixture.fetcher.entered:
		t.Fatalf("a fifth item started while %d held the slots", maxConcurrentWork)
	case <-time.After(200 * time.Millisecond):
	}
	if maximum := fixture.fetcher.maximumConcurrency(); maximum != maxConcurrentWork {
		t.Errorf("concurrent fetches = %d, want at most %d", maximum, maxConcurrentWork)
	}

	fixture.fetcher.releaseAll()
	fixture.waitForWork()
	fixture.shutdown(t)
}

// detectionGate blocks every Evaluate until the test opens the gate, and
// reports which detection entered.
type detectionGate struct {
	mutex   sync.Mutex
	release chan struct{}
}

func newDetectionGate() *detectionGate {
	return &detectionGate{release: make(chan struct{})}
}

func (gate *detectionGate) logic(detectionID string, entered chan<- string) stubDetection {
	return func(context.Context, detection.Window) ([]detection.Proposal, error) {
		// Send while holding the mutex, so a test that has read count entries
		// knows every sender captured the gate's current release channel.
		gate.mutex.Lock()
		release := gate.release
		entered <- detectionID
		gate.mutex.Unlock()
		<-release
		return nil, nil
	}
}

func (gate *detectionGate) open() {
	gate.mutex.Lock()
	close(gate.release)
	gate.release = make(chan struct{})
	gate.mutex.Unlock()
}

func waitForDetectionEntries(t *testing.T, entered <-chan string, count int) []string {
	t.Helper()
	detectionIDs := make([]string, 0, count)
	for index := 0; index < count; index++ {
		select {
		case detectionID := <-entered:
			detectionIDs = append(detectionIDs, detectionID)
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d detection items entered Evaluate", index, count)
		}
	}
	return detectionIDs
}

func TestLoopRoundRobinsDetectionItems(t *testing.T) {
	anchor := detectionAnchor()
	gate := newDetectionGate()
	entered := make(chan string, 16)
	detectionIDs := []string{
		"detection-a", "detection-b", "detection-c",
		"detection-d", "detection-e", "detection-f",
	}
	registrations := make([]detection.Registration, 0, len(detectionIDs))
	for _, detectionID := range detectionIDs {
		registrations = append(registrations, schedulerRegistration(t, detectionID, "SHADOW",
			schedulerDataset, gate.logic(detectionID, entered)))
	}
	fixture := newSchedulerFixture(t, registrations, func(files *config.Files) {
		files.Pipelines[0].Schedule.Every = 0
	})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
	completeMaintenance(t, fixture.database)

	fixture.tick(t)
	first := waitForDetectionEntries(t, entered, maxConcurrentWork)
	slices.Sort(first)
	if want := detectionIDs[:maxConcurrentWork]; !slices.Equal(first, want) {
		t.Fatalf("first tick ran %v, want %v", first, want)
	}
	gate.open()
	fixture.waitForWork()

	// New data makes every detection due again, including the two the first
	// tick could not start.
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(5*time.Minute))
	fixture.tick(t)
	second := waitForDetectionEntries(t, entered, maxConcurrentWork)
	slices.Sort(second)
	wantSecond := []string{"detection-a", "detection-b", "detection-e", "detection-f"}
	if !slices.Equal(second, wantSecond) {
		t.Fatalf("second tick ran %v, want %v", second, wantSecond)
	}
	gate.open()
	fixture.waitForWork()

	for _, detectionID := range []string{"detection-e", "detection-f"} {
		if count := countDetectionRuns(t, fixture.database, detectionID); count != 1 {
			t.Errorf("detection runs of %q = %d, want 1", detectionID, count)
		}
	}
	fixture.shutdown(t)
}

func TestLoopStartsMaintenanceBeforeDetectionItemsWithoutDueWindows(t *testing.T) {
	anchor := detectionAnchor()
	detectionIDs := []string{"detection-a", "detection-b", "detection-c", "detection-d"}
	registrations := make([]detection.Registration, 0, len(detectionIDs))
	for _, detectionID := range detectionIDs {
		registrations = append(registrations, schedulerRegistration(t, detectionID, "SHADOW",
			schedulerDataset, stubDetection(nil)))
	}
	fixture := newSchedulerFixture(t, registrations, func(files *config.Files) {
		files.Pipelines[0].Schedule.Every = 0
	})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(2*time.Minute))
	for _, detectionID := range detectionIDs {
		insertDetectionRun(t, fixture.database, detectionRunSpec{
			detectionID: detectionID,
			status:      detection.RunStatusOK,
			trigger:     detection.TriggerScheduled,
			windowStart: anchor.Add(-15 * time.Minute),
			windowEnd:   anchor,
			startedAt:   anchor.Add(-time.Hour),
			revision:    1,
		})
	}

	fixture.tick(t)
	fixture.waitForWork()

	fixture.loop.mutex.Lock()
	attempted := fixture.loop.lastMaintenanceAttempt
	fixture.loop.mutex.Unlock()
	if attempted.IsZero() {
		t.Fatal("maintenance did not start")
	}
	for _, detectionID := range detectionIDs {
		if count := countDetectionRuns(t, fixture.database, detectionID); count != 1 {
			t.Errorf("detection runs of %q = %d, want the history row only", detectionID, count)
		}
	}
	if held := len(fixture.loop.slots); held != 0 {
		t.Errorf("slots held after the tick = %d, want 0", held)
	}
	fixture.shutdown(t)
}

func TestLoopReservesARunIDForScheduledPipelines(t *testing.T) {
	fixture := newSchedulerFixture(t, nil, func(files *config.Files) {
		files.Pipelines[0].Variables = map[string]config.Variable{
			"unset": {Type: "string", Required: true},
		}
	})
	fixture.tick(t)
	fixture.waitForWork()

	var rows []struct {
		Status  string `gorm:"column:status"`
		Trigger string `gorm:"column:trigger"`
	}
	err := fixture.database.Raw("SELECT status, trigger FROM pipeline_runs").Scan(&rows).Error
	if err != nil {
		t.Fatalf("read the pipeline runs: %v", err)
	}
	if len(rows) != 1 || rows[0].Status != string(pipeline.StatusFailed) ||
		rows[0].Trigger != string(pipeline.TriggerScheduled) {
		t.Fatalf("pipeline runs = %+v, want one FAILED SCHEDULED row", rows)
	}

	fixture.tick(t)
	fixture.waitForWork()
	if count := countPipelineRuns(t, fixture.database); count != 1 {
		t.Errorf("pipeline runs after the next tick = %d, want 1", count)
	}
	fixture.shutdown(t)
}

func assertReplicaLockFree(t *testing.T, database *gorm.DB) {
	t.Helper()
	sqlDatabase, err := database.DB()
	if err != nil {
		t.Fatalf("read the connection pool: %v", err)
	}
	ctx := context.Background()
	connection, err := sqlDatabase.Conn(ctx)
	if err != nil {
		t.Fatalf("reserve a connection: %v", err)
	}
	defer func() { _ = connection.Close() }()

	var acquired bool
	err = connection.QueryRowContext(ctx,
		"SELECT pg_try_advisory_lock(hashtextextended($1, 0))", replicaLockKey).Scan(&acquired)
	if err != nil {
		t.Fatalf("take the replica lock: %v", err)
	}
	if !acquired {
		t.Fatal("the replica lock is still held after Shutdown")
	}
	if _, err := connection.ExecContext(ctx,
		"SELECT pg_advisory_unlock(hashtextextended($1, 0))", replicaLockKey); err != nil {
		t.Fatalf("release the replica lock: %v", err)
	}
}

func TestLoopShutdownWaitsForADetectionWindow(t *testing.T) {
	anchor := detectionAnchor()
	entered := make(chan struct{})
	release := make(chan struct{})
	registration := schedulerRegistration(t, "detection-shutdown", "SHADOW", schedulerDataset,
		stubDetection(func(context.Context, detection.Window) ([]detection.Proposal, error) {
			close(entered)
			<-release
			return nil, nil
		}))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
	fixture.tick(t)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the detection window did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- fixture.loop.Shutdown(ctx) }()
	eventually(t, func() bool { return fixture.loop.stopContext.Err() != nil })
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown() returned %v before the window finished", err)
	default:
	}
	close(release)
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown() error = %v, want nil", err)
	}

	runs := loadDetectionRuns(t, fixture.database, "detection-shutdown")
	if len(runs) != 1 || runs[0].Status != string(detection.RunStatusOK) {
		t.Fatalf("detection runs after shutdown = %+v, want one OK row", runs)
	}
	assertReplicaLockFree(t, fixture.database)
}

func TestLoopShutdownCancelsAPipelineAtTheDeadline(t *testing.T) {
	fixture := newSchedulerFixture(t, nil)
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
	fixture.fetcher.block = true
	fixture.tick(t)
	waitForFetches(t, fixture.fetcher, 1)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := fixture.loop.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown() error = %v, want context.DeadlineExceeded", err)
	}

	var status, runError string
	err := fixture.database.Raw(
		"SELECT status, coalesce(error, '') FROM pipeline_runs").Row().Scan(&status, &runError)
	if err != nil {
		t.Fatalf("read the pipeline run: %v", err)
	}
	if status != string(pipeline.StatusFailed) || runError != pipeline.ErrServerShutdown.Error() {
		t.Errorf("run status/error = %q/%q, want FAILED/%q",
			status, runError, pipeline.ErrServerShutdown.Error())
	}
	assertReplicaLockFree(t, fixture.database)
}

func TestLoopPipelineDueRules(t *testing.T) {
	t.Run("starts a pipeline without a scheduled run", func(t *testing.T) {
		fixture := newSchedulerFixture(t, nil)
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
		fixture.tick(t)
		fixture.waitForWork()

		if count := countPipelineRuns(t, fixture.database); count != 1 {
			t.Fatalf("pipeline runs = %d, want 1", count)
		}
		status, trigger := singlePipelineRun(t, fixture.database)
		if status != string(pipeline.StatusOK) || trigger != string(pipeline.TriggerScheduled) {
			t.Errorf("run status/trigger = %q/%q, want OK/SCHEDULED", status, trigger)
		}
	})

	t.Run("starts when the last scheduled start is older than every", func(t *testing.T) {
		fixture := newSchedulerFixture(t, nil)
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
		insertPipelineRun(t, fixture.database, schedulerPipelineID, pipeline.StatusOK,
			pipeline.TriggerScheduled, time.Now().UTC().Add(-6*time.Minute))
		fixture.tick(t)
		fixture.waitForWork()

		if count := countPipelineRuns(t, fixture.database); count != 2 {
			t.Fatalf("pipeline runs = %d, want the old run and a new one", count)
		}
	})

	t.Run("does not start when the last scheduled start is recent", func(t *testing.T) {
		fixture := newSchedulerFixture(t, nil)
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
		insertPipelineRun(t, fixture.database, schedulerPipelineID, pipeline.StatusOK,
			pipeline.TriggerScheduled, time.Now().UTC().Add(-2*time.Minute))
		fixture.tick(t)
		fixture.waitForWork()

		if count := countPipelineRuns(t, fixture.database); count != 1 {
			t.Fatalf("pipeline runs = %d, want the recent run only", count)
		}
	})

	t.Run("ignores manual runs when deciding", func(t *testing.T) {
		fixture := newSchedulerFixture(t, nil)
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
		insertPipelineRun(t, fixture.database, schedulerPipelineID, pipeline.StatusOK,
			pipeline.TriggerManual, time.Now().UTC().Add(-6*time.Minute))
		insertPipelineRun(t, fixture.database, schedulerPipelineID, pipeline.StatusOK,
			pipeline.TriggerScheduled, time.Now().UTC().Add(-2*time.Minute))
		fixture.tick(t)
		fixture.waitForWork()

		if count := countPipelineRuns(t, fixture.database); count != 2 {
			t.Fatalf("pipeline runs = %d, want the two existing rows only", count)
		}
	})

	t.Run("never starts a pipeline without every", func(t *testing.T) {
		fixture := newSchedulerFixture(t, nil, func(files *config.Files) {
			files.Pipelines[0].Schedule.Every = 0
		})
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
		fixture.tick(t)
		fixture.waitForWork()

		if count := countPipelineRuns(t, fixture.database); count != 0 {
			t.Fatalf("pipeline runs = %d, want none for a pipeline without every", count)
		}
	})

	t.Run("does not start a pipeline still running from an earlier tick", func(t *testing.T) {
		fixture := newSchedulerFixture(t, nil)
		fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
		fixture.fetcher.block = true
		fixture.tick(t)
		waitForFetches(t, fixture.fetcher, 1)

		fixture.tick(t)
		if count := countPipelineRuns(t, fixture.database); count != 1 {
			t.Fatalf("pipeline runs = %d, want the running item only", count)
		}
		fixture.fetcher.releaseAll()
		fixture.waitForWork()
		fixture.shutdown(t)
	})
}

func TestLoopRunsOneReplicaAtATime(t *testing.T) {
	fixture := newSchedulerFixture(t, nil)
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, time.Time{})
	fixture.fetcher.block = true
	first := fixture.loop
	second := fixture.newLoop(t)

	if err := first.Tick(context.Background()); err != nil {
		t.Fatalf("first Tick() error = %v", err)
	}
	waitForFetches(t, fixture.fetcher, 1)
	// The pipeline is due again, so only the replica lock keeps the second
	// loop from starting its own run.
	backdatePipelineRuns(t, fixture.database)
	if err := second.Tick(context.Background()); err != nil {
		t.Fatalf("second Tick() error = %v", err)
	}
	if count := countPipelineRuns(t, fixture.database); count != 1 {
		t.Fatalf("pipeline runs after the second replica ticked = %d, want 1", count)
	}

	fixture.fetcher.releaseAll()
	waitForPipelineStatus(t, fixture.database, pipeline.StatusOK)
	if err := first.Shutdown(context.Background()); err != nil {
		t.Fatalf("first Shutdown() error = %v", err)
	}

	if err := second.Tick(context.Background()); err != nil {
		t.Fatalf("second Tick() after the first shut down error = %v", err)
	}
	waitForFetches(t, fixture.fetcher, 1)
	if count := countPipelineRuns(t, fixture.database); count != 2 {
		t.Fatalf("pipeline runs after the second replica took over = %d, want 2", count)
	}
	if err := second.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown() error = %v", err)
	}
}

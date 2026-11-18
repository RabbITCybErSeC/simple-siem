package pipeline

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/fetcher"
	"gorm.io/gorm"
)

const (
	secondPipelineID = "edr-events"
	secondDataset    = "edr_events"
)

// manualFetcher blocks inside Fetch until release is closed, and reports every
// entered request so tests need no sleeps to know a run is fetching.
type manualFetcher struct {
	entered chan fetcher.FetchRequest
	release chan struct{}
}

func newManualFetcher() *manualFetcher {
	return &manualFetcher{
		entered: make(chan fetcher.FetchRequest, 4),
		release: make(chan struct{}),
	}
}

func (fake *manualFetcher) Fetch(ctx context.Context, request fetcher.FetchRequest,
	_ func([]fetcher.SourceRecord) error) (fetcher.FetchStatus, error) {
	select {
	case fake.entered <- request:
	case <-ctx.Done():
		return canceledFetchStatus(ctx), ctx.Err()
	}
	select {
	case <-fake.release:
		return fetcher.FetchStatus{Status: fetcher.StatusOK}, nil
	case <-ctx.Done():
		return canceledFetchStatus(ctx), ctx.Err()
	}
}

func canceledFetchStatus(ctx context.Context) fetcher.FetchStatus {
	return fetcher.FetchStatus{
		Status: fetcher.StatusFailed,
		Errors: []fetcher.FetchError{{Code: fetcher.ErrorCodeCanceled, Message: ctx.Err().Error()}},
	}
}

func newManualRunner(t *testing.T, fake fetcher.Fetcher, configure ...func(*config.Files)) (*ManualRuns, *gorm.DB) {
	t.Helper()
	runner, database := newRunner(t, fake, configure...)
	return NewManualRuns(runner), database
}

func validManualWindow() Window {
	now := time.Now().UTC().Truncate(time.Second)
	return Window{Start: now.Add(-2 * time.Hour), End: now.Add(-time.Hour)}
}

func addSecondPipeline(files *config.Files) {
	second := files.Pipelines[0]
	second.ID = secondPipelineID
	second.Fetchers = []config.FetcherStep{{
		ID:  "edr",
		Ref: "elastic-dev",
		Inputs: map[string]config.Input{
			"index":          {Literal: "edr-*"},
			"query_template": {Literal: "auth-events"},
		},
	}}
	second.Processors = []config.Processor{{
		ID:       "to-udm",
		Type:     "converter",
		From:     "edr.records",
		Mappings: []string{"mappings/auth.yaml"},
		Output:   "udm.edr_events",
	}}
	second.Outputs = map[string]config.Output{
		secondDataset: {From: "udm.edr_events"},
	}
	files.Pipelines = append(files.Pipelines, second)
}

// eventually polls condition until it holds or the test times out.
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

func waitForRunRow(t *testing.T, database *gorm.DB, runID string) runRow {
	t.Helper()
	var row runRow
	eventually(t, func() bool {
		err := database.Where("id = ?", runID).Take(&row).Error
		if err == nil {
			return true
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatalf("load run row %s: %v", runID, err)
		}
		return false
	})
	return row
}

func waitForFinishedRun(t *testing.T, database *gorm.DB, runID string, want RunStatus) runRow {
	t.Helper()
	var row runRow
	eventually(t, func() bool {
		err := database.Where("id = ?", runID).Take(&row).Error
		if err != nil {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				t.Fatalf("load run row %s: %v", runID, err)
			}
			return false
		}
		return row.Status != string(StatusRunning)
	})
	if row.Status != string(want) {
		t.Fatalf("run %s status = %q, want %q", runID, row.Status, want)
	}
	return row
}

func startWhenManualLockFree(t *testing.T, manualRuns *ManualRuns, pipelineID string, window Window) string {
	t.Helper()
	var id string
	eventually(t, func() bool {
		var err error
		id, err = manualRuns.Start(context.Background(), pipelineID, window, nil)
		switch {
		case err == nil:
			return true
		case !errors.Is(err, ErrRunInProgress):
			t.Fatalf("Start() error = %v, want ErrRunInProgress while the previous run releases its lock", err)
		}
		return false
	})
	return id
}

func insertLastRun(t *testing.T, database *gorm.DB, pipelineID string, status RunStatus,
	trigger Trigger, recordsWritten int, startedAt time.Time) string {
	t.Helper()
	var id string
	err := database.Raw(`INSERT INTO pipeline_runs
		(pipeline_id, dataset, status, trigger, records_written, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		RETURNING id::text`,
		pipelineID, testDataset, string(status), string(trigger), recordsWritten,
		startedAt, startedAt.Add(time.Minute)).Row().Scan(&id)
	if err != nil {
		t.Fatalf("insert a pipeline run: %v", err)
	}
	return id
}

func TestLastRuns(t *testing.T) {
	database := databasetest.New(t)
	registerDatasetWithWatermark(t, database, time.Now().UTC().Truncate(time.Second))
	startedAt := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	older := insertLastRun(t, database, testPipelineID, StatusOK, TriggerScheduled, 5, startedAt)
	newer := insertLastRun(t, database, testPipelineID, StatusFailed, TriggerManual, 7, startedAt.Add(time.Hour))

	summaries, err := LastRuns(context.Background(), database, []string{testPipelineID, "no-runs"})
	if err != nil {
		t.Fatalf("LastRuns() error = %v", err)
	}
	summary, found := summaries[testPipelineID]
	if !found {
		t.Fatalf("LastRuns() = %v, want the newest run of %q", summaries, testPipelineID)
	}
	if summary.ID != newer || summary.ID == older {
		t.Errorf("summary id = %q, want the newest %q (not %q)", summary.ID, newer, older)
	}
	if summary.Status != StatusFailed || summary.Trigger != TriggerManual {
		t.Errorf("summary status/trigger = %q/%q, want FAILED/MANUAL", summary.Status, summary.Trigger)
	}
	if summary.RecordsWritten != 7 {
		t.Errorf("summary records written = %d, want 7", summary.RecordsWritten)
	}
	if !summary.StartedAt.Equal(startedAt.Add(time.Hour)) {
		t.Errorf("summary started at = %s, want %s", summary.StartedAt, startedAt.Add(time.Hour))
	}
	wantFinished := startedAt.Add(time.Hour + time.Minute)
	if summary.FinishedAt == nil || !summary.FinishedAt.Equal(wantFinished) {
		t.Errorf("summary finished at = %v, want %s", summary.FinishedAt, wantFinished)
	}
	if _, found := summaries["no-runs"]; found {
		t.Errorf("LastRuns() contains a summary for a pipeline without runs")
	}

	empty, err := LastRuns(context.Background(), database, nil)
	if err != nil {
		t.Fatalf("LastRuns(nil) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("LastRuns(nil) = %v, want an empty map", empty)
	}
}

func TestManualRunsStartAndFinish(t *testing.T) {
	fake := newManualFetcher()
	manualRuns, database := newManualRunner(t, fake)
	window := validManualWindow()

	startContext, cancelStart := context.WithCancel(context.Background())
	id, err := manualRuns.Start(startContext, testPipelineID, window, nil)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if id == "" {
		t.Fatal("Start() id = \"\", want a reserved run id")
	}
	request := <-fake.entered
	if !request.Window.Start.Equal(window.Start) || !request.Window.End.Equal(window.End) {
		t.Errorf("fetch window = [%s, %s), want [%s, %s)",
			request.Window.Start, request.Window.End, window.Start, window.End)
	}
	cancelStart()

	row := waitForRunRow(t, database, id)
	if row.Status != string(StatusRunning) {
		t.Errorf("row status while fetching = %q, want RUNNING", row.Status)
	}
	if row.Trigger != string(TriggerManual) {
		t.Errorf("row trigger = %q, want MANUAL", row.Trigger)
	}

	close(fake.release)
	row = waitForFinishedRun(t, database, id, StatusOK)
	if row.Trigger != string(TriggerManual) {
		t.Errorf("finished row trigger = %q, want MANUAL", row.Trigger)
	}

	secondID := startWhenManualLockFree(t, manualRuns, testPipelineID, window)
	waitForFinishedRun(t, database, secondID, StatusOK)
	if err := manualRuns.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown() error = %v", err)
	}
}

func TestManualRunsRejectsConcurrentRun(t *testing.T) {
	fake := newManualFetcher()
	runner, database := newRunner(t, fake, addSecondPipeline)
	first := NewManualRuns(runner)
	second := NewManualRuns(runner)
	window := validManualWindow()

	firstID, err := first.Start(context.Background(), testPipelineID, window, nil)
	if err != nil {
		t.Fatalf("first Start() error = %v", err)
	}
	if firstID == "" {
		t.Fatal("first Start() id = \"\", want a reserved run id")
	}
	<-fake.entered

	rowsBefore := countRunRows(t, database)
	if _, err := second.Start(context.Background(), testPipelineID, window, nil); !errors.Is(err, ErrRunInProgress) {
		t.Errorf("second Start() error = %v, want ErrRunInProgress", err)
	}
	if rowsAfter := countRunRows(t, database); rowsAfter != rowsBefore {
		t.Errorf("run rows after the rejected Start = %d, want the unchanged %d", rowsAfter, rowsBefore)
	}

	secondID, err := second.Start(context.Background(), secondPipelineID, window, nil)
	if err != nil {
		t.Fatalf("Start() of another pipeline error = %v, want no block", err)
	}
	<-fake.entered

	close(fake.release)
	waitForFinishedRun(t, database, firstID, StatusOK)
	waitForFinishedRun(t, database, secondID, StatusOK)
	if err := first.Shutdown(context.Background()); err != nil {
		t.Errorf("first Shutdown() error = %v", err)
	}
	if err := second.Shutdown(context.Background()); err != nil {
		t.Errorf("second Shutdown() error = %v", err)
	}
}

func TestManualRunsWindowValidation(t *testing.T) {
	fake := newManualFetcher()
	manualRuns, database := newManualRunner(t, fake)
	now := time.Now().UTC().Truncate(time.Second)
	valid := Window{Start: now.Add(-2 * time.Hour), End: now.Add(-time.Hour)}
	tests := []struct {
		name   string
		window Window
	}{
		{
			name:   "fractional second",
			window: Window{Start: valid.Start.Add(time.Millisecond), End: valid.End},
		},
		{
			name:   "start not before end",
			window: Window{Start: valid.End, End: valid.End},
		},
		{
			name:   "longer than max catch up",
			window: Window{Start: valid.End.Add(-7 * time.Hour), End: valid.End},
		},
		{
			name:   "end in the future",
			window: Window{Start: valid.End, End: now.Add(time.Hour)},
		},
		{
			name:   "start before retention",
			window: Window{Start: now.Add(-25 * time.Hour), End: now.Add(-24*time.Hour - time.Minute)},
		},
	}

	rowsBefore := countRunRows(t, database)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := manualRuns.Start(context.Background(), testPipelineID, test.window, nil)
			var windowError WindowError
			if !errors.As(err, &windowError) {
				t.Fatalf("Start() error = %v, want a WindowError", err)
			}
			if windowError.Message == "" {
				t.Error("WindowError.Message = \"\", want a message safe to return")
			}
			if rowsAfter := countRunRows(t, database); rowsAfter != rowsBefore {
				t.Errorf("run rows = %d, want the unchanged %d", rowsAfter, rowsBefore)
			}
		})
	}
	if err := manualRuns.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown() error = %v", err)
	}
}

func TestManualRunsUnknownPipeline(t *testing.T) {
	fake := newManualFetcher()
	manualRuns, database := newManualRunner(t, fake)

	_, err := manualRuns.Start(context.Background(), "missing", validManualWindow(), nil)
	if !errors.Is(err, ErrUnknownPipeline) {
		t.Errorf("Start() error = %v, want ErrUnknownPipeline", err)
	}
	if count := countRunRows(t, database); count != 0 {
		t.Errorf("run rows = %d, want 0", count)
	}
	if err := manualRuns.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown() error = %v", err)
	}
}

func TestManualRunsBeforeRunFailureLeavesNoRowOrLock(t *testing.T) {
	fake := newManualFetcher()
	manualRuns, database := newManualRunner(t, fake)
	window := validManualWindow()

	_, err := manualRuns.Start(context.Background(), testPipelineID, window, func(string) error {
		return errors.New("audit failed")
	})
	if err == nil || err.Error() != "audit failed" {
		t.Fatalf("Start() error = %v, want the beforeRun failure", err)
	}
	if count := countRunRows(t, database); count != 0 {
		t.Errorf("run rows after a failed beforeRun = %d, want 0", count)
	}
	if len(fake.entered) != 0 {
		t.Error("a run reached the fetcher after a failed beforeRun")
	}

	id, err := manualRuns.Start(context.Background(), testPipelineID, window, nil)
	if err != nil {
		t.Fatalf("Start() after a failed beforeRun error = %v, want the lock free", err)
	}
	<-fake.entered
	close(fake.release)
	waitForFinishedRun(t, database, id, StatusOK)
	if err := manualRuns.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown() error = %v", err)
	}
}

func TestManualRunsShutdown(t *testing.T) {
	t.Run("no runs", func(t *testing.T) {
		fake := newManualFetcher()
		manualRuns, _ := newManualRunner(t, fake)
		if err := manualRuns.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown() error = %v, want nil", err)
		}
		if _, err := manualRuns.Start(context.Background(), testPipelineID, validManualWindow(), nil); !errors.Is(err, ErrServerShutdown) {
			t.Errorf("Start() after Shutdown() error = %v, want ErrServerShutdown", err)
		}
	})

	t.Run("cancels a blocking run", func(t *testing.T) {
		fake := newManualFetcher()
		manualRuns, database := newManualRunner(t, fake)
		id, err := manualRuns.Start(context.Background(), testPipelineID, validManualWindow(), nil)
		if err != nil {
			t.Fatalf("Start() error = %v", err)
		}
		if id == "" {
			t.Fatal("Start() id = \"\", want a reserved run id")
		}
		<-fake.entered

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		err = manualRuns.Shutdown(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Shutdown() error = %v, want context.DeadlineExceeded", err)
		}

		row := loadRunRow(t, database, id)
		if row.Status != string(StatusFailed) {
			t.Errorf("row status = %q, want FAILED (never RUNNING)", row.Status)
		}
		if row.Error == nil || *row.Error != ErrServerShutdown.Error() {
			t.Errorf("row error = %v, want %q", row.Error, ErrServerShutdown.Error())
		}
		if row.FinishedAt == nil {
			t.Error("row finished at = nil, want a finish time")
		}
	})
}

package scheduler

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/cases"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"gorm.io/gorm"
)

func insertSchedulerOperator(t *testing.T, database *gorm.DB) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO users (email, display_name)
		VALUES ('scheduler-operator@example.test', 'Scheduler Operator')
		RETURNING id::text`).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert scheduler operator: %v", err)
	}
	return id
}

func changeSchedulerMode(t *testing.T, database *gorm.DB, manifest config.DetectionManifest,
	target, resumeFrom string, version int, operator string) detection.RuntimeState {
	t.Helper()
	state, err := detection.ChangeMode(context.Background(), database, manifest,
		detection.ModeChange{
			Target:     target,
			Reason:     "scheduler test " + target,
			ResumeFrom: resumeFrom,
			Version:    version,
			ActorID:    operator,
		},
		audit.Event{ActorType: "USER", ActorID: &operator})
	if err != nil {
		t.Fatalf("ChangeMode(%s) error = %v", target, err)
	}
	return state
}

func schedulerProposalDetection() stubDetection {
	return func(_ context.Context, window detection.Window) ([]detection.Proposal, error) {
		subject := ocsf.NewAuthentication(window.Start.Add(time.Minute), ocsf.ActivityLogon)
		auth, _ := subject.AsAuthentication()
		auth.User.Name = "alice"
		auth.DstEndpoint.Hostname = "web01"
		auth.StatusID = ocsf.StatusSuccess
		return []detection.Proposal{{
			Subject:  subject,
			Summary:  "10 failed logons, then a success",
			Severity: detection.SeverityHigh,
			Evidence: []detection.Evidence{{
				SourceKey: dataset.SourceKey{
					FetcherInstanceID: "fixture",
					Index:             "auth",
					DocumentID:        "doc-1",
				},
				EventTime: window.Start.Add(time.Minute),
			}},
		}}, nil
	}
}

func TestLoopDisabledModeStopsRunsOnEveryReplicaNextTick(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-disabled-next", "ENABLED", schedulerDataset,
		stubDetection(nil))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
	operator := insertSchedulerOperator(t, fixture.database)
	manifest := fixture.registry.Manifests["detection-disabled-next"]
	state := changeSchedulerMode(t, fixture.database, manifest, "DISABLED", "", 0, operator)
	if state.Status != "DISABLED" || state.Version != 1 {
		t.Fatalf("disabled state = %+v, want DISABLED v1", state)
	}

	first := fixture.loop
	if err := first.Tick(context.Background()); err != nil {
		t.Fatalf("first Tick() error = %v", err)
	}
	fixture.waitForWork()
	if count := countDetectionRuns(t, fixture.database, "detection-disabled-next"); count != 0 {
		t.Fatalf("detection runs after disable = %d, want 0", count)
	}

	second := fixture.newLoop(t)
	if err := second.Tick(context.Background()); err != nil {
		t.Fatalf("second replica Tick() error = %v", err)
	}
	if err := first.Shutdown(context.Background()); err != nil {
		t.Fatalf("first Shutdown() error = %v", err)
	}
	if err := second.Tick(context.Background()); err != nil {
		t.Fatalf("second replica Tick() after takeover error = %v", err)
	}
	second.waiter.Wait()
	if count := countDetectionRuns(t, fixture.database, "detection-disabled-next"); count != 0 {
		t.Fatalf("detection runs after second replica took over = %d, want 0", count)
	}
}

func TestLoopShadowModeStoresProposalsWithoutLiveCases(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-shadow", "ENABLED", schedulerDataset,
		schedulerProposalDetection())
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor)
	fixture.detections.Alerts = &alerts.Service{
		Hooks: cases.NewService(fixture.database, "http://localhost", 1000),
	}
	err := fixture.database.Exec(`
		WITH analyst AS (
			INSERT INTO users (email, display_name, on_call)
			VALUES ('oncall-shadow@example.test', 'On Call', true)
			RETURNING id
		)
		INSERT INTO user_roles (user_id, role_name)
		SELECT id, 'ANALYST' FROM analyst`).Error
	if err != nil {
		t.Fatalf("insert on-call analyst: %v", err)
	}
	operator := insertSchedulerOperator(t, fixture.database)
	manifest := fixture.registry.Manifests["detection-shadow"]
	changeSchedulerMode(t, fixture.database, manifest, "SHADOW", "", 0, operator)

	fixture.tick(t)
	fixture.waitForWork()

	runs := loadDetectionRuns(t, fixture.database, "detection-shadow")
	if len(runs) != 1 {
		t.Fatalf("detection runs = %d, want 1", len(runs))
	}
	if runs[0].Status != string(detection.RunStatusOK) || runs[0].Mode != string(detection.RunModeShadow) {
		t.Errorf("shadow run = %+v, want OK in SHADOW mode", runs[0])
	}
	if got := countRows(t, fixture.database, "detection_proposals"); got != 1 {
		t.Errorf("detection proposals = %d, want 1", got)
	}
	if got := countRows(t, fixture.database, "alerts"); got != 0 {
		t.Errorf("alerts = %d, want 0 for a shadow run", got)
	}
	if got := countRows(t, fixture.database, "cases"); got != 0 {
		t.Errorf("cases = %d, want 0 for a shadow run", got)
	}
}

func TestLoopResumeNowSkipsMissedWindowsAndStartsAtCurrentWindow(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-resume-now", "ENABLED", schedulerDataset,
		stubDetection(nil))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.detections.Alerts = &alerts.Service{}
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(20*time.Minute))
	insertDetectionRun(t, fixture.database, detectionRunSpec{
		detectionID: "detection-resume-now",
		status:      detection.RunStatusOK,
		trigger:     detection.TriggerScheduled,
		windowStart: anchor.Add(-15 * time.Minute),
		windowEnd:   anchor,
		startedAt:   anchor.Add(-time.Hour),
		revision:    1,
	})
	operator := insertSchedulerOperator(t, fixture.database)
	manifest := fixture.registry.Manifests["detection-resume-now"]
	changeSchedulerMode(t, fixture.database, manifest, "DISABLED", "", 0, operator)
	state := changeSchedulerMode(t, fixture.database, manifest, "SHADOW", "NOW", 1, operator)
	if state.SkipBefore == nil {
		t.Fatal("resume from now did not set skip_before")
	}
	boundary := *state.SkipBefore
	err := fixture.database.Transaction(func(transaction *gorm.DB) error {
		return fixture.store.WriteBatch(context.Background(), transaction, schedulerDataset, dataset.Batch{
			RunID:          "test-advance-to-boundary",
			FetchWatermark: boundary,
		})
	})
	if err != nil {
		t.Fatalf("advance dataset watermark to the resume boundary: %v", err)
	}

	fixture.tick(t)
	fixture.waitForWork()

	runs := loadDetectionRuns(t, fixture.database, "detection-resume-now")
	if len(runs) != 3 {
		t.Fatalf("detection runs = %+v, want history, disabled skip, and current window", runs)
	}
	var skip *detectionRunRow
	var current *detectionRunRow
	for index := range runs {
		run := &runs[index]
		if run.Error != nil && *run.Error == detection.SkipReasonDisabled {
			skip = run
		}
		if run.Status == string(detection.RunStatusOK) && run.WindowEnd.Equal(boundary) {
			current = run
		}
	}
	if skip == nil || skip.Status != string(detection.RunStatusFailed) ||
		skip.Trigger != string(detection.TriggerScheduled) ||
		!skip.WindowEnd.Equal(boundary.Add(-5*time.Minute)) {
		t.Errorf("disabled skip row = %+v, want a scheduled skip ending just before %s", skip, boundary)
	}
	if current == nil || current.Mode != string(detection.RunModeShadow) {
		t.Errorf("current window run = %+v, want an OK SHADOW run ending at %s", current, boundary)
	}
	if count := countSkipAuditEvents(t, fixture.database, "detection-resume-now"); count != 1 {
		t.Errorf("skip audit events = %d, want 1", count)
	}

	fixture.tick(t)
	fixture.waitForWork()
	if count := countDetectionRuns(t, fixture.database, "detection-resume-now"); count != 3 {
		t.Errorf("detection runs after another tick = %d, want the skip applied once", count)
	}
}

func TestLoopResumeLastWindowBackfillsMissedWindows(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-resume-last", "ENABLED", schedulerDataset,
		stubDetection(nil))
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.detections.Alerts = &alerts.Service{}
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, anchor.Add(10*time.Minute))
	insertDetectionRun(t, fixture.database, detectionRunSpec{
		detectionID: "detection-resume-last",
		status:      detection.RunStatusOK,
		trigger:     detection.TriggerScheduled,
		windowStart: anchor.Add(-15 * time.Minute),
		windowEnd:   anchor,
		startedAt:   anchor.Add(-time.Hour),
		revision:    1,
	})
	operator := insertSchedulerOperator(t, fixture.database)
	manifest := fixture.registry.Manifests["detection-resume-last"]
	changeSchedulerMode(t, fixture.database, manifest, "DISABLED", "", 0, operator)
	state := changeSchedulerMode(t, fixture.database, manifest, "ENABLED", "LAST_WINDOW", 1, operator)
	if state.SkipBefore != nil {
		t.Fatalf("resume from last window skip_before = %v, want nil", state.SkipBefore)
	}

	fixture.tick(t)
	fixture.waitForWork()

	runs := loadDetectionRuns(t, fixture.database, "detection-resume-last")
	if len(runs) != 3 {
		t.Fatalf("detection runs = %+v, want history and two backfilled windows", runs)
	}
	for index, wantEnd := range []time.Time{anchor.Add(5 * time.Minute), anchor.Add(10 * time.Minute)} {
		run := runs[index+1]
		if run.Status != string(detection.RunStatusOK) || !run.WindowEnd.Equal(wantEnd) ||
			run.Trigger != string(detection.TriggerScheduled) {
			t.Errorf("backfilled run %d = %+v, want OK scheduled ending %s", index, run, wantEnd)
		}
	}
	if count := countSkipRecords(t, fixture.database, "detection-resume-last",
		detection.SkipReasonDisabled); count != 0 {
		t.Errorf("disabled skip records = %d, want 0 for last-window backfill", count)
	}
}

func TestRunDetectionResumeSkipStaysOnCadenceWithoutStalling(t *testing.T) {
	anchor := detectionAnchor()
	registration := schedulerRegistration(t, "detection-resume-cadence", "DISABLED", schedulerDataset,
		stubDetection(nil))
	manifestText := strings.Replace(string(registration.Manifest),
		"  size: 15m\n  every: 5m", "  size: 5m\n  every: 15m", 1)
	if manifestText == string(registration.Manifest) {
		t.Fatal("test manifest window fields not found")
	}
	registration.Manifest = []byte(manifestText)
	fixture := newSchedulerFixture(t, []detection.Registration{registration})
	fixture.detections.Alerts = &alerts.Service{}

	every := 15 * time.Minute
	size := 5 * time.Minute
	next := anchor.Add(every)
	skipBefore := next.Add(5 * time.Minute)
	resumedWindow := next.Add(every)
	fixture.registerDataset(t, schedulerDataset, 24*time.Hour, resumedWindow)
	insertDetectionRun(t, fixture.database, detectionRunSpec{
		detectionID: "detection-resume-cadence",
		status:      detection.RunStatusOK,
		trigger:     detection.TriggerScheduled,
		windowStart: anchor.Add(-size),
		windowEnd:   anchor,
		startedAt:   anchor.Add(-time.Hour),
		revision:    1,
	})
	watermarks, err := fixture.store.Watermarks(context.Background(), []string{schedulerDataset})
	if err != nil {
		t.Fatalf("read watermarks: %v", err)
	}
	manifest := fixture.registry.Manifests["detection-resume-cadence"]
	fixture.loop.runDetection(registration, manifest, watermarks, anchor.Add(time.Hour), &skipBefore)

	runs := loadDetectionRuns(t, fixture.database, "detection-resume-cadence")
	if len(runs) != 3 {
		t.Fatalf("detection runs = %+v, want history, disabled skip, and resumed window", runs)
	}
	var skip *detectionRunRow
	var resumed *detectionRunRow
	for index := range runs {
		run := &runs[index]
		if run.Error != nil && *run.Error == detection.SkipReasonDisabled {
			skip = run
		}
		if run.Status == string(detection.RunStatusOK) && run.WindowEnd.Equal(resumedWindow) {
			resumed = run
		}
	}
	if skip == nil || skip.Status != string(detection.RunStatusFailed) ||
		skip.Trigger != string(detection.TriggerScheduled) ||
		!skip.WindowStart.Equal(next.Add(-size)) || !skip.WindowEnd.Equal(next) {
		t.Errorf("disabled skip row = %+v, want [%s, %s)", skip, next.Add(-size), next)
	}
	if resumed == nil || resumed.Mode != string(detection.RunModeShadow) {
		t.Errorf("resumed run = %+v, want an OK SHADOW run ending at %s", resumed, resumedWindow)
	}
	if count := countSkipAuditEvents(t, fixture.database, "detection-resume-cadence"); count != 1 {
		t.Errorf("skip audit events = %d, want 1", count)
	}

	fixture.loop.runDetection(registration, manifest, watermarks, anchor.Add(time.Hour), &skipBefore)
	if count := countDetectionRuns(t, fixture.database, "detection-resume-cadence"); count != 3 {
		t.Errorf("detection runs after another runDetection = %d, want the skip applied once", count)
	}
}

func countRows(t *testing.T, database *gorm.DB, table string) int64 {
	t.Helper()
	var count int64
	if err := database.Raw("SELECT count(*) FROM " + table).Scan(&count).Error; err != nil {
		t.Fatalf("count %s rows: %v", table, err)
	}
	return count
}

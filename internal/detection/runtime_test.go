package detection

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"gorm.io/gorm"
)

func insertRuntimeOperator(t *testing.T, database *gorm.DB) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO users (email, display_name)
		VALUES ('runtime-operator@example.test', 'Runtime Operator')
		RETURNING id::text`).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert runtime operator: %v", err)
	}
	return id
}

func runtimeAuditEvent(actorID string) audit.Event {
	return audit.Event{
		ActorType:      "USER",
		ActorID:        &actorID,
		ActorSessionID: nil,
		RequestID:      "request-runtime",
		SourceIP:       net.ParseIP("192.0.2.10"),
	}
}

func countRuntimeRows(t *testing.T, database *gorm.DB, table string) int64 {
	t.Helper()
	var count int64
	if err := database.Raw("SELECT count(*) FROM " + table).Scan(&count).Error; err != nil {
		t.Fatalf("count %s rows: %v", table, err)
	}
	return count
}

func countStatusAuditEvents(t *testing.T, database *gorm.DB) int64 {
	t.Helper()
	var count int64
	err := database.Raw(`
		SELECT count(*) FROM audit_events
		WHERE event_name = 'simple_siem.detection.status_changed'`).Scan(&count).Error
	if err != nil {
		t.Fatalf("count status audit events: %v", err)
	}
	return count
}

func TestChangeModeValidatesInputAndLeavesStateUntouched(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	operator := insertRuntimeOperator(t, fixture.database)
	manifest := fixture.manifest

	tests := []struct {
		name   string
		change ModeChange
		want   error
	}{
		{
			name:   "blank reason",
			change: ModeChange{Target: "ENABLED", Reason: "   ", Version: 0, ActorID: operator},
			want:   ErrInvalidReason,
		},
		{
			name:   "too long reason",
			change: ModeChange{Target: "ENABLED", Reason: strings.Repeat("a", 501), Version: 0, ActorID: operator},
			want:   ErrInvalidReason,
		},
		{
			name:   "control character reason",
			change: ModeChange{Target: "ENABLED", Reason: "ok\x00bad", Version: 0, ActorID: operator},
			want:   ErrInvalidReason,
		},
		{
			name:   "invalid target",
			change: ModeChange{Target: "BOGUS", Reason: "valid reason", Version: 0, ActorID: operator},
			want:   ErrInvalidMode,
		},
		{
			name:   "invalid resumeFrom",
			change: ModeChange{Target: "ENABLED", Reason: "valid reason", ResumeFrom: "LATER", Version: 0, ActorID: operator},
			want:   ErrInvalidResumeFrom,
		},
		{
			name:   "stale version",
			change: ModeChange{Target: "ENABLED", Reason: "valid reason", Version: 3, ActorID: operator},
			want:   ErrVersionConflict,
		},
		{
			name:   "unchanged mode",
			change: ModeChange{Target: "SHADOW", Reason: "valid reason", Version: 0, ActorID: operator},
			want:   ErrModeUnchanged,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state, err := ChangeMode(context.Background(), fixture.database, manifest, test.change,
				runtimeAuditEvent(operator))
			if !errors.Is(err, test.want) {
				t.Fatalf("ChangeMode() error = %v, want %v", err, test.want)
			}
			if state != (RuntimeState{}) {
				t.Errorf("ChangeMode() state = %+v, want zero state", state)
			}
		})
	}
	if count := countRuntimeRows(t, fixture.database, "detection_runtime"); count != 0 {
		t.Errorf("detection_runtime rows = %d, want 0", count)
	}
	if count := countStatusAuditEvents(t, fixture.database); count != 0 {
		t.Errorf("status audit events = %d, want 0", count)
	}
	if count := countRuntimeRows(t, fixture.database, "event_outbox"); count != 0 {
		t.Errorf("event_outbox rows = %d, want 0", count)
	}
}

func TestChangeModeUpdatesRuntimeWithAuditAndOutbox(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	operator := insertRuntimeOperator(t, fixture.database)
	event := runtimeAuditEvent(operator)
	event.ActorSessionID = ptrString("11111111-1111-1111-1111-111111111111")

	state, err := ChangeMode(context.Background(), fixture.database, fixture.manifest,
		ModeChange{Target: "ENABLED", Reason: "  Tuned threshold  ", Version: 0, ActorID: operator}, event)
	if err != nil {
		t.Fatalf("ChangeMode() error = %v, want nil", err)
	}
	if state.Status != "ENABLED" || state.Version != 1 || state.Reason == nil || *state.Reason != "Tuned threshold" {
		t.Errorf("state = %+v, want ENABLED v1 with trimmed reason", state)
	}
	if state.ChangedBy == nil || *state.ChangedBy != operator || state.ChangedAt == nil || state.ChangedAt.IsZero() {
		t.Errorf("state changed_by/changed_at = %v/%v, want actor and time", state.ChangedBy, state.ChangedAt)
	}
	if state.SkipBefore != nil {
		t.Errorf("skipBefore = %v, want nil for SHADOW to ENABLED", state.SkipBefore)
	}

	var auditRow struct {
		EventName      string `gorm:"column:event_name"`
		EventCategory  string `gorm:"column:event_category"`
		EventOutcome   string `gorm:"column:event_outcome"`
		ActorType      string `gorm:"column:actor_type"`
		ActorID        string `gorm:"column:actor_id"`
		ActorSessionID string `gorm:"column:actor_session_id"`
		RequestID      string `gorm:"column:request_id"`
		SourceIP       string `gorm:"column:source_ip"`
		TargetType     string `gorm:"column:target_type"`
		TargetID       string `gorm:"column:target_id"`
		Action         string `gorm:"column:action"`
		Changes        string `gorm:"column:changes"`
	}
	err = fixture.database.Raw(`
		SELECT event_name, event_category, event_outcome, actor_type, actor_id::text AS actor_id,
		       actor_session_id::text AS actor_session_id, request_id, host(source_ip) AS source_ip,
		       target_type, target_id, action, changes::text AS changes
		FROM audit_events
		WHERE event_name = 'simple_siem.detection.status_changed'`).Scan(&auditRow).Error
	if err != nil {
		t.Fatalf("read status audit event: %v", err)
	}
	if auditRow.EventName != "simple_siem.detection.status_changed" ||
		auditRow.EventCategory != "DETECTION" || auditRow.EventOutcome != "SUCCESS" ||
		auditRow.ActorType != "USER" || auditRow.ActorID != operator ||
		auditRow.ActorSessionID != "11111111-1111-1111-1111-111111111111" || auditRow.RequestID != "request-runtime" ||
		auditRow.SourceIP != "::ffff:192.0.2.10" || auditRow.TargetType != "DETECTION" ||
		auditRow.TargetID != fixture.manifest.ID || auditRow.Action != "update" {
		t.Errorf("status audit row = %+v", auditRow)
	}
	for _, want := range []string{`"from": "SHADOW"`, `"to": "ENABLED"`, `"reason": "Tuned threshold"`} {
		if !strings.Contains(auditRow.Changes, want) {
			t.Errorf("audit changes %s missing %s", auditRow.Changes, want)
		}
	}

	var outboxRow struct {
		Type      string `gorm:"column:type"`
		Version   int    `gorm:"column:version"`
		SubjectID string `gorm:"column:subject_id"`
		Actor     string `gorm:"column:actor"`
		Payload   string `gorm:"column:payload"`
	}
	err = fixture.database.Raw(`
		SELECT type, version, subject_id, actor::text AS actor, payload::text AS payload
		FROM event_outbox WHERE type = 'detection.status_changed'`).Scan(&outboxRow).Error
	if err != nil {
		t.Fatalf("read status outbox event: %v", err)
	}
	if outboxRow.Type != "detection.status_changed" || outboxRow.Version != 1 ||
		outboxRow.SubjectID != fixture.manifest.ID ||
		!strings.Contains(outboxRow.Actor, operator) ||
		!strings.Contains(outboxRow.Payload, `"to": "ENABLED"`) ||
		!strings.Contains(outboxRow.Payload, `"from": "SHADOW"`) {
		t.Errorf("status outbox row = %+v", outboxRow)
	}
}

func TestChangeModeResumeSemantics(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"),
		[2]string{"severity: HIGH", "severity: HIGH\ninitialStatus: DISABLED"})
	operator := insertRuntimeOperator(t, fixture.database)
	manifest := fixture.manifest

	state, err := ChangeMode(context.Background(), fixture.database, manifest,
		ModeChange{Target: "SHADOW", Reason: "Resume from now", ResumeFrom: "NOW", Version: 0, ActorID: operator},
		runtimeAuditEvent(operator))
	if err != nil {
		t.Fatalf("ChangeMode(disabled to shadow, now) error = %v", err)
	}
	if state.SkipBefore == nil {
		t.Fatal("skip_before = nil, want the current window boundary for resume from now")
	}
	if !state.SkipBefore.Equal(state.SkipBefore.UTC().Truncate(5 * time.Minute)) {
		t.Errorf("skip_before = %s, want a 5m-aligned boundary", state.SkipBefore)
	}

	state, err = ChangeMode(context.Background(), fixture.database, manifest,
		ModeChange{Target: "DISABLED", Reason: "Stop while noisy", Version: 1, ActorID: operator},
		runtimeAuditEvent(operator))
	if err != nil {
		t.Fatalf("ChangeMode(shadow to disabled) error = %v", err)
	}
	if state.Status != "DISABLED" || state.Version != 2 || state.SkipBefore != nil {
		t.Errorf("disabled state = %+v, want DISABLED v2 without skip boundary", state)
	}

	state, err = ChangeMode(context.Background(), fixture.database, manifest,
		ModeChange{Target: "ENABLED", Reason: "Backfill the last window", ResumeFrom: "LAST_WINDOW", Version: 2, ActorID: operator},
		runtimeAuditEvent(operator))
	if err != nil {
		t.Fatalf("ChangeMode(disabled to enabled, last window) error = %v", err)
	}
	if state.Status != "ENABLED" || state.Version != 3 || state.SkipBefore != nil {
		t.Errorf("last-window state = %+v, want ENABLED v3 without skip boundary", state)
	}
	if count := countStatusAuditEvents(t, fixture.database); count != 3 {
		t.Errorf("status audit events = %d, want 3", count)
	}
}

func TestChangeModeConcurrentChangesOneWins(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	operator := insertRuntimeOperator(t, fixture.database)
	manifest := fixture.manifest
	changes := []ModeChange{
		{Target: "ENABLED", Reason: "First change", Version: 0, ActorID: operator},
		{Target: "DISABLED", Reason: "Second change", Version: 0, ActorID: operator},
	}
	start := make(chan struct{})
	type outcome struct {
		state RuntimeState
		err   error
	}
	outcomes := make(chan outcome, len(changes))
	var waitGroup sync.WaitGroup
	for _, change := range changes {
		waitGroup.Add(1)
		go func(change ModeChange) {
			defer waitGroup.Done()
			<-start
			state, err := ChangeMode(context.Background(), fixture.database, manifest, change,
				runtimeAuditEvent(operator))
			outcomes <- outcome{state: state, err: err}
		}(change)
	}
	close(start)
	waitGroup.Wait()
	close(outcomes)

	var successes, conflicts int
	for item := range outcomes {
		switch {
		case item.err == nil:
			successes++
			if item.state.Version != 1 {
				t.Errorf("winning version = %d, want 1", item.state.Version)
			}
		case errors.Is(item.err, ErrVersionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected ChangeMode() error = %v", item.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("outcomes = %d successes, %d conflicts; want 1 and 1", successes, conflicts)
	}
	if count := countStatusAuditEvents(t, fixture.database); count != 1 {
		t.Errorf("status audit events = %d, want 1", count)
	}
	if count := countRuntimeRows(t, fixture.database, "event_outbox"); count != 1 {
		t.Errorf("status outbox events = %d, want 1", count)
	}
}

func TestChangeModeRollsBackWhenAuditFails(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	operator := insertRuntimeOperator(t, fixture.database)
	err := fixture.database.Exec(`
		CREATE FUNCTION fail_status_audit() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = 'simple_siem.detection.status_changed' THEN
				RAISE EXCEPTION 'audit storage unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
		CREATE TRIGGER fail_status_audit BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_status_audit();`).Error
	if err != nil {
		t.Fatalf("install failing audit trigger: %v", err)
	}

	_, err = ChangeMode(context.Background(), fixture.database, fixture.manifest,
		ModeChange{Target: "ENABLED", Reason: "Must roll back", Version: 0, ActorID: operator},
		runtimeAuditEvent(operator))
	if err == nil {
		t.Fatal("ChangeMode() error = nil, want the audit failure")
	}
	if count := countRuntimeRows(t, fixture.database, "detection_runtime"); count != 0 {
		t.Errorf("detection_runtime rows after audit failure = %d, want 0", count)
	}
	if count := countStatusAuditEvents(t, fixture.database); count != 0 {
		t.Errorf("status audit events after audit failure = %d, want 0", count)
	}
	if count := countRuntimeRows(t, fixture.database, "event_outbox"); count != 0 {
		t.Errorf("event_outbox rows after audit failure = %d, want 0", count)
	}
}

func TestRuntimeStatesExposeVersionAndControlFields(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	registry := fixture.runner.Registry
	states, err := RuntimeStates(context.Background(), fixture.database, registry)
	if err != nil {
		t.Fatalf("RuntimeStates() error = %v", err)
	}
	initial := states[fixture.manifest.ID]
	if initial.Status != "SHADOW" || initial.Version != 0 || initial.SkipBefore != nil {
		t.Errorf("initial runtime state = %+v, want SHADOW v0 without skip boundary", initial)
	}

	operator := insertRuntimeOperator(t, fixture.database)
	boundary := time.Now().UTC().Truncate(time.Minute)
	err = fixture.database.Exec(`
		INSERT INTO detection_runtime (detection_id, status, reason, changed_by, changed_at, skip_before, version)
		VALUES (?, 'DISABLED', 'fixture', ?, ?, ?, 4)`,
		fixture.manifest.ID, operator, boundary, boundary).Error
	if err != nil {
		t.Fatalf("insert runtime row: %v", err)
	}
	states, err = RuntimeStates(context.Background(), fixture.database, registry)
	if err != nil {
		t.Fatalf("RuntimeStates() error = %v", err)
	}
	got := states[fixture.manifest.ID]
	if got.Status != "DISABLED" || got.Version != 4 || got.Reason == nil || *got.Reason != "fixture" ||
		got.ChangedBy == nil || *got.ChangedBy != operator || got.SkipBefore == nil ||
		!got.SkipBefore.Equal(boundary) {
		t.Errorf("runtime state = %+v, want persisted controls", got)
	}
}

func TestRunHistoryReturnsBoundedNewestFirstPages(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	base := time.Now().UTC().Truncate(time.Second).Add(-4 * time.Hour)
	inserted := make([]string, 0, 5)
	for index := 0; index < 5; index++ {
		startedAt := base.Add(time.Duration(index) * time.Minute)
		windowEnd := startedAt.Add(15 * time.Minute)
		status := "OK"
		mode := "ENABLED"
		runError := ""
		switch index {
		case 1:
			status, mode = "FAILED", "SHADOW"
			runError = "raw evaluation detail"
		case 3:
			status, mode, runError = "FAILED", "SHADOW", SkipReasonDisabled
		}
		var id string
		err := fixture.database.Raw(`
			INSERT INTO detection_runs (detection_id, detection_version, status, window_start, window_end,
			                            revision, rows_read, proposals, mode, trigger, alerts_created,
			                            alerts_merged, proposals_deduplicated, error, started_at, finished_at)
			VALUES (?, '1.0.0', ?, ?, ?, ?, ?, ?, ?, 'SCHEDULED', ?, ?, ?, ?, ?, ?)
			RETURNING id::text`,
			fixture.manifest.ID, status, windowEnd.Add(-15*time.Minute), windowEnd,
			index+1, index+2, index+3, mode, index, index, index, datasetError(runError),
			startedAt, startedAt.Add(time.Duration(index+1)*100*time.Millisecond)).Scan(&id).Error
		if err != nil {
			t.Fatalf("insert history run %d: %v", index, err)
		}
		inserted = append(inserted, id)
	}
	slices.Reverse(inserted)

	rows, total, err := RunHistory(context.Background(), fixture.database, fixture.manifest.ID, 1, 2)
	if err != nil {
		t.Fatalf("RunHistory(page 1) error = %v", err)
	}
	if total != 5 || len(rows) != 2 {
		t.Fatalf("page 1 total/rows = %d/%d, want 5/2", total, len(rows))
	}
	if rows[0].ID != inserted[0] || rows[1].ID != inserted[1] {
		t.Errorf("page 1 ids = %s,%s, want newest %s,%s", rows[0].ID, rows[1].ID, inserted[0], inserted[1])
	}
	first := rows[0]
	if first.Status != RunStatusOK || first.Mode != RunModeEnabled || first.Trigger != TriggerScheduled ||
		first.Revision != 5 || first.RowsRead != 6 || first.Proposals != 7 ||
		first.AlertsCreated != 4 || first.AlertsMerged != 4 || first.ProposalsDeduplicated != 4 ||
		first.DurationMs != 500 || first.Error != nil {
		t.Errorf("newest run = %+v, want all counters and duration", first)
	}
	if rows[1].Status != RunStatusFailed || rows[1].Mode != RunModeShadow || rows[1].Error == nil ||
		*rows[1].Error != SkipReasonDisabled {
		t.Errorf("second run = %+v, want recorded SHADOW failure", rows[1])
	}

	middlePage, total, err := RunHistory(context.Background(), fixture.database, fixture.manifest.ID, 2, 2)
	if err != nil {
		t.Fatalf("RunHistory(page 2) error = %v", err)
	}
	if total != 5 || len(middlePage) != 2 || middlePage[1].Error == nil ||
		*middlePage[1].Error != "raw evaluation detail" {
		t.Errorf("page 2 = %+v, want the raw stored error preserved", middlePage)
	}
	lastPage, total, err := RunHistory(context.Background(), fixture.database, fixture.manifest.ID, 3, 2)
	if err != nil {
		t.Fatalf("RunHistory(page 3) error = %v", err)
	}
	if total != 5 || len(lastPage) != 1 || lastPage[0].ID != inserted[4] || lastPage[0].Error != nil {
		t.Errorf("page 3 = %d rows total %d, want the oldest successful run", len(lastPage), total)
	}

	if _, _, err := RunHistory(context.Background(), fixture.database, fixture.manifest.ID, 0, 2); !errors.Is(err, ErrInvalidHistoryPage) {
		t.Errorf("RunHistory(page 0) error = %v, want ErrInvalidHistoryPage", err)
	}
	if _, _, err := RunHistory(context.Background(), fixture.database, fixture.manifest.ID, audit.MaxPage+1, 2); !errors.Is(err, ErrInvalidHistoryPage) {
		t.Errorf("RunHistory(page over max) error = %v, want ErrInvalidHistoryPage", err)
	}
	if _, _, err := RunHistory(context.Background(), fixture.database, fixture.manifest.ID, 1, 0); err == nil {
		t.Error("RunHistory(pageSize 0) error = nil, want an error")
	}
	empty, total, err := RunHistory(context.Background(), fixture.database, "missing-detection", 1, 10)
	if err != nil {
		t.Fatalf("RunHistory(unknown) error = %v", err)
	}
	if total != 0 || empty == nil || len(empty) != 0 {
		t.Errorf("RunHistory(unknown) = %v/%d, want empty page", empty, total)
	}
}

func datasetError(message string) *string {
	if message == "" {
		return nil
	}
	return &message
}

func ptrString(value string) *string {
	return &value
}

func TestRunnerReportsActiveRunAcrossReplicas(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	logic := stubDetection(func(ctx context.Context, _ Window) ([]Proposal, error) {
		entered <- struct{}{}
		select {
		case <-release:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	fixture := newRunnerFixture(t, logic, configFilesWriting("auth_events"))
	fixture.markReady(t, "auth_events")
	replica := &Runner{
		Database: fixture.database,
		Store:    fixture.store,
		Registry: fixture.runner.Registry,
		Logger:   fixture.runner.Logger,
		Alerts:   fixture.runner.Alerts,
	}
	ctx := context.Background()
	before, err := replica.Running(ctx, []string{fixture.manifest.ID})
	if err != nil {
		t.Fatalf("Running(before) error = %v", err)
	}
	if before[fixture.manifest.ID] {
		t.Fatal("Running(before) = true, want false")
	}

	finished := make(chan error, 1)
	go func() {
		_, err := fixture.runner.RunWindow(ctx, fixture.registration, fixture.end, RunOptions{})
		finished <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the detection run did not reach evaluation")
	}

	for name, runner := range map[string]*Runner{"other replica": replica, "owning replica": fixture.runner} {
		running, err := runner.Running(ctx, []string{fixture.manifest.ID, "another-detection"})
		if err != nil {
			t.Fatalf("%s Running() error = %v", name, err)
		}
		if !running[fixture.manifest.ID] {
			t.Errorf("%s Running() = %v, want the detection active", name, running)
		}
		if running["another-detection"] {
			t.Errorf("%s Running() marked another detections active", name)
		}
	}
	var activeRows int
	if err := fixture.database.Raw("SELECT count(*) FROM detection_run_activity").Scan(&activeRows).Error; err != nil {
		t.Fatalf("count activity rows: %v", err)
	}
	if activeRows != 1 {
		t.Errorf("activity rows during evaluation = %d, want 1", activeRows)
	}

	close(release)
	if err := <-finished; err != nil {
		t.Fatalf("RunWindow() error = %v, want nil", err)
	}
	after, err := replica.Running(ctx, []string{fixture.manifest.ID})
	if err != nil {
		t.Fatalf("Running(after) error = %v", err)
	}
	if after[fixture.manifest.ID] {
		t.Error("Running(after) = true, want false")
	}
	if count := countRuntimeRows(t, fixture.database, "detection_run_activity"); count != 0 {
		t.Errorf("activity rows after evaluation = %d, want 0", count)
	}
}

func TestRunWindowClearsActivityWhenRunTransactionPanics(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	fixture.markReady(t, "auth_events")

	callback := "test:panic_detection_run_insert"
	err := fixture.database.Callback().Create().Before("gorm:create").Register(callback, func(transaction *gorm.DB) {
		if transaction.Statement.Schema != nil && transaction.Statement.Schema.Table == "detection_runs" {
			panic("forced run insert panic")
		}
	})
	if err != nil {
		t.Fatalf("register GORM callback: %v", err)
	}
	t.Cleanup(func() {
		if err := fixture.database.Callback().Create().Remove(callback); err != nil {
			t.Errorf("remove GORM callback: %v", err)
		}
	})

	func() {
		defer func() {
			recovered := recover()
			if recovered == nil {
				t.Fatal("RunWindow() did not panic, want the forced insert panic")
			}
			if message, ok := recovered.(string); !ok || message != "forced run insert panic" {
				t.Fatalf("RunWindow() panic = %v, want the forced insert panic", recovered)
			}
		}()
		_, _ = fixture.run(t)
	}()

	if count := countRows(t, fixture.database, &runRow{}); count != 0 {
		t.Errorf("detection_runs rows after panic = %d, want the transaction rolled back", count)
	}
	if count := countRuntimeRows(t, fixture.database, "detection_run_activity"); count != 0 {
		t.Errorf("activity rows after panic = %d, want 0", count)
	}
	running, err := fixture.runner.Running(context.Background(), []string{fixture.manifest.ID})
	if err != nil {
		t.Fatalf("Running() error = %v", err)
	}
	if running[fixture.manifest.ID] {
		t.Error("Running() reported the detection active after the panic cleanup")
	}
}

func TestRunningIgnoresAndPrunesExpiredActivity(t *testing.T) {
	fixture := newRunnerFixture(t, noopDetection{}, configFilesWriting("auth_events"))
	ctx := context.Background()
	err := fixture.database.Exec(`
		INSERT INTO detection_run_activity (detection_id, window_start, window_end, trigger,
		                                    started_at, lease_expires_at)
		VALUES (?, now() - interval '10 minutes', now() - interval '5 minutes', 'MANUAL',
		        now() - interval '10 minutes', now() - interval '1 second'),
		       (?, now() - interval '2 minutes', now() - interval '1 minute', 'SCHEDULED',
		        now(), now() + interval '1 minute')`,
		fixture.manifest.ID, "live-detection").Error
	if err != nil {
		t.Fatalf("insert activity rows: %v", err)
	}

	running, err := fixture.runner.Running(ctx, []string{fixture.manifest.ID, "live-detection"})
	if err != nil {
		t.Fatalf("Running() error = %v", err)
	}
	if running[fixture.manifest.ID] {
		t.Error("Running() reported an expired crashed run as active")
	}
	if !running["live-detection"] {
		t.Error("Running() missed a live run recorded by another replica")
	}

	pruned, err := PruneExpiredActivity(ctx, fixture.database)
	if err != nil {
		t.Fatalf("PruneExpiredActivity() error = %v", err)
	}
	if pruned != 1 {
		t.Errorf("PruneExpiredActivity() = %d, want 1", pruned)
	}
	if count := countRuntimeRows(t, fixture.database, "detection_run_activity"); count != 1 {
		t.Errorf("activity rows after prune = %d, want the live row", count)
	}
	pruned, err = PruneExpiredActivity(ctx, fixture.database)
	if err != nil || pruned != 0 {
		t.Errorf("second PruneExpiredActivity() = %d/%v, want 0/nil", pruned, err)
	}
}

package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"gorm.io/gorm"
)

// countingExpireStore counts Expire calls while delegating to the real store.
type countingExpireStore struct {
	dataset.Store
	calls int
}

func (store *countingExpireStore) Expire(ctx context.Context, transaction *gorm.DB,
	datasetName string, now time.Time) (dataset.ExpireResult, error) {
	store.calls++
	return store.Store.Expire(ctx, transaction, datasetName, now)
}

// failingExpireStore counts Expire calls and fails every one.
type failingExpireStore struct {
	dataset.Store
	err   error
	calls int
}

func (store *failingExpireStore) Expire(context.Context, *gorm.DB, string, time.Time) (dataset.ExpireResult, error) {
	store.calls++
	return dataset.ExpireResult{}, store.err
}

func newMaintenanceFixture(t *testing.T) (*gorm.DB, *dataset.PostgresStore) {
	t.Helper()
	database := databasetest.New(t)
	return database, dataset.NewPostgresStore(database)
}

func newMaintenanceLoop(t *testing.T, database *gorm.DB, files config.Files, store dataset.Store) *Loop {
	t.Helper()
	loop := New(Dependencies{
		Database: database,
		Files:    files,
		Store:    store,
		Logger:   slog.New(slog.DiscardHandler),
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = loop.Shutdown(ctx)
	})
	return loop
}

// maintenanceFiles configures one pipeline writing the named datasets.
func maintenanceFiles(retention time.Duration, datasetNames ...string) config.Files {
	outputs := make(map[string]config.Output, len(datasetNames))
	for _, name := range datasetNames {
		configured := config.Duration(retention)
		outputs[name] = config.Output{Retention: &configured}
	}
	return config.Files{Pipelines: []config.Pipeline{{
		ID:      "auth-events",
		Outputs: outputs,
	}}}
}

func registerMaintenanceDataset(t *testing.T, database *gorm.DB, store *dataset.PostgresStore,
	name string, retention time.Duration) {
	t.Helper()
	err := database.Transaction(func(transaction *gorm.DB) error {
		return store.RegisterDataset(context.Background(), transaction, dataset.Dataset{
			Name:       name,
			PipelineID: "auth-events",
			Retention:  retention,
		})
	})
	if err != nil {
		t.Fatalf("register dataset %q: %v", name, err)
	}
}

func insertMaintenanceQuarantineRows(t *testing.T, database *gorm.DB, datasetName string, rows int) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO dataset_quarantine
			(dataset, source_key_hash, fetcher_instance_id, source_index, document_id,
			 payload, payload_truncated, errors, pipeline_run_id, created_at)
		SELECT ?, sha256(i::text::bytea), 'fetcher', 'logs', 'doc-' || i,
		       'payload', false, '[]', 'run-1', now() - interval '100 hours'
		FROM generate_series(1, ?) AS i`, datasetName, rows).Error
	if err != nil {
		t.Fatalf("insert %d quarantine rows: %v", rows, err)
	}
}

// insertMaintenanceDetectionRun inserts a finished OK run ending at windowEnd.
func insertMaintenanceDetectionRun(t *testing.T, database *gorm.DB, detectionID string,
	windowEnd, finishedAt time.Time) string {
	t.Helper()
	return insertMaintenanceDetectionRunWithMode(t, database, detectionID, "SHADOW", windowEnd, finishedAt)
}

// insertMaintenanceDetectionRunWithMode inserts a finished OK run with mode.
func insertMaintenanceDetectionRunWithMode(t *testing.T, database *gorm.DB, detectionID, mode string,
	windowEnd, finishedAt time.Time) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO detection_runs
			(detection_id, detection_version, status, mode, window_start, window_end,
			 revision, started_at, finished_at)
		VALUES (?, '0.1.0', 'OK', ?, ?, ?, 1, ?, ?)
		RETURNING id::text`,
		detectionID, mode, windowEnd.Add(-time.Hour), windowEnd,
		finishedAt.Add(-time.Minute), finishedAt).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert detection run: %v", err)
	}
	return id
}

func insertMaintenanceProposal(t *testing.T, database *gorm.DB, runID, identityHash string,
	createdAt time.Time) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO detection_proposals
			(detection_run_id, identity_hash, identity, subject, summary, severity,
			 evidence, created_at)
		VALUES (?, ?, '{}', '{}', 'maintenance proposal', 'LOW', '{}', ?)
		RETURNING id::text`, runID, identityHash, createdAt).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert detection proposal: %v", err)
	}
	return id
}

func insertMaintenanceAlert(t *testing.T, database *gorm.DB, identityHash string,
	createdAt time.Time) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO alerts
			(detection_id, detection_version, identity_hash, identity_schema_version,
			 identity, subject, summary, severity, first_event_at, last_event_at,
			 evidence_count, created_at, updated_at)
		VALUES ('bruteforce-login', '0.1.0', ?, 1, '{}', '{}', 'maintenance alert',
		        'LOW', ?, ?, 1, ?, ?)
		RETURNING id::text`,
		identityHash, createdAt, createdAt, createdAt, createdAt).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert alert: %v", err)
	}
	return id
}

func insertMaintenanceEvidence(t *testing.T, database *gorm.DB, alertID string, createdAt time.Time) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO alert_evidence
			(alert_id, source_key_hash, fetcher_instance_id, source_index,
			 document_id, event_time, observed_at)
		VALUES (?, sha256('maintenance evidence'), 'fetcher', 'logs', 'doc-1', ?, ?)`,
		alertID, createdAt, createdAt).Error
	if err != nil {
		t.Fatalf("insert alert evidence: %v", err)
	}
}

func insertMaintenanceOccurrence(t *testing.T, database *gorm.DB, alertID, runID string,
	createdAt time.Time) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO alert_occurrences
			(alert_id, detection_run_id, new_evidence_count, first_event_at,
			 last_event_at, observed_at)
		VALUES (?, ?, 1, ?, ?, ?)`,
		alertID, runID, createdAt, createdAt, createdAt).Error
	if err != nil {
		t.Fatalf("insert alert occurrence: %v", err)
	}
}

func insertMaintenanceCase(t *testing.T, database *gorm.DB, createdAt time.Time) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO cases
			(title, status, severity, detection_id, first_event_at, last_event_at,
			 created_at, updated_at)
		VALUES ('maintenance case', 'OPEN', 'LOW', 'bruteforce-login', ?, ?, ?, ?)
		RETURNING id::text`, createdAt, createdAt, createdAt, createdAt).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert case: %v", err)
	}
	return id
}

func insertMaintenanceCaseAlert(t *testing.T, database *gorm.DB, caseID, alertID string,
	createdAt time.Time) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO case_alerts (case_id, alert_id, created_at)
		VALUES (?, ?, ?)`, caseID, alertID, createdAt).Error
	if err != nil {
		t.Fatalf("insert case alert: %v", err)
	}
}

func insertMaintenancePipelineRun(t *testing.T, database *gorm.DB, datasetName, status string,
	startedAt time.Time) string {
	t.Helper()
	var id string
	err := database.Raw(`
		INSERT INTO pipeline_runs (pipeline_id, dataset, status, started_at)
		VALUES ('auth-events', ?, ?, ?)
		RETURNING id::text`, datasetName, status, startedAt).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert pipeline run: %v", err)
	}
	return id
}

func insertMaintenanceAuditEvent(t *testing.T, database *gorm.DB, name string, createdAt time.Time) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO audit_events
			(event_name, event_category, event_outcome, actor_type, target_type,
			 target_id, action, changes, created_at)
		VALUES (?, 'MAINTENANCE', 'SUCCESS', 'SYSTEM', 'MAINTENANCE', 'test', 'test', '{}', ?)`,
		name, createdAt).Error
	if err != nil {
		t.Fatalf("insert audit event %q: %v", name, err)
	}
}

type maintenanceEvent struct {
	TargetType string         `gorm:"column:target_type"`
	TargetID   string         `gorm:"column:target_id"`
	Action     string         `gorm:"column:action"`
	Changes    map[string]any `gorm:"column:changes;serializer:json"`
}

func maintenanceEvents(t *testing.T, database *gorm.DB, name string) []maintenanceEvent {
	t.Helper()
	var events []maintenanceEvent
	err := database.Raw(`
		SELECT target_type, target_id, action, changes
		FROM audit_events
		WHERE event_name = ?
		ORDER BY id`, name).Scan(&events).Error
	if err != nil {
		t.Fatalf("read audit events %q: %v", name, err)
	}
	return events
}

func changeInt(t *testing.T, changes map[string]any, key string) int64 {
	t.Helper()
	value, found := changes[key]
	if !found {
		t.Fatalf("changes has no %q: %v", key, changes)
	}
	number, ok := value.(float64)
	if !ok {
		t.Fatalf("change %q = %v (%T), want a number", key, value, value)
	}
	return int64(number)
}

func changeMap(t *testing.T, changes map[string]any, key string) map[string]any {
	t.Helper()
	value, found := changes[key]
	if !found {
		t.Fatalf("changes has no %q: %v", key, changes)
	}
	nested, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("change %q = %v (%T), want an object", key, value, value)
	}
	return nested
}

func countMaintenanceRows(t *testing.T, database *gorm.DB, table, condition string, arguments ...any) int64 {
	t.Helper()
	statement := "SELECT count(*) FROM " + table
	if condition != "" {
		statement += " WHERE " + condition
	}
	var count int64
	if err := database.Raw(statement, arguments...).Scan(&count).Error; err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

func maintenanceRowExists(t *testing.T, database *gorm.DB, table, id string) bool {
	t.Helper()
	var exists bool
	err := database.Raw("SELECT EXISTS (SELECT 1 FROM "+table+" WHERE id = ?)", id).Scan(&exists).Error
	if err != nil {
		t.Fatalf("look up %s row %s: %v", table, id, err)
	}
	return exists
}

func TestMaintenanceDue(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	loop := newMaintenanceLoop(t, database, config.Files{}, store)
	now := time.Now().UTC()

	due, err := loop.maintenanceDue(context.Background())
	if err != nil {
		t.Fatalf("maintenanceDue: %v", err)
	}
	if !due {
		t.Error("maintenance is not due on a database without a completion")
	}

	insertMaintenanceAuditEvent(t, database, maintenanceCompletedEvent, now.Add(-3*time.Hour))
	due, err = loop.maintenanceDue(context.Background())
	if err != nil {
		t.Fatalf("maintenanceDue: %v", err)
	}
	if due {
		t.Error("maintenance is due within 24 hours of the last completion")
	}

	if err := database.Exec("UPDATE audit_events SET created_at = ? WHERE event_name = ?",
		now.Add(-25*time.Hour), maintenanceCompletedEvent).Error; err != nil {
		t.Fatalf("backdate the completed event: %v", err)
	}
	due, err = loop.maintenanceDue(context.Background())
	if err != nil {
		t.Fatalf("maintenanceDue: %v", err)
	}
	if !due {
		t.Error("maintenance is not due 25 hours after the last completion")
	}
}

func TestMaintenanceExpiresDatasetsInBatches(t *testing.T) {
	t.Run("expires the expired quarantine rows", func(t *testing.T) {
		database, store := newMaintenanceFixture(t)
		counting := &countingExpireStore{Store: store}
		registerMaintenanceDataset(t, database, store, "auth_events", 72*time.Hour)
		insertMaintenanceQuarantineRows(t, database, "auth_events", dataset.ExpireBatchRows+3)
		loop := newMaintenanceLoop(t, database, maintenanceFiles(72*time.Hour, "auth_events"), counting)

		if err := loop.maintain(context.Background()); err != nil {
			t.Fatalf("maintain: %v", err)
		}
		if counting.calls != 2 {
			t.Errorf("Expire calls = %d, want 2", counting.calls)
		}

		events := maintenanceEvents(t, database, datasetExpiredEvent)
		if len(events) != 2 {
			t.Fatalf("dataset_expired events = %d, want 2", len(events))
		}
		wantCounts := []int64{int64(dataset.ExpireBatchRows), 3}
		for index, want := range wantCounts {
			if events[index].TargetType != "DATASET" || events[index].TargetID != "auth_events" {
				t.Errorf("event %d target = %s %s, want DATASET auth_events",
					index, events[index].TargetType, events[index].TargetID)
			}
			if got := changeInt(t, events[index].Changes, "quarantineRowsDeleted"); got != want {
				t.Errorf("event %d deleted %d quarantine rows, want %d", index, got, want)
			}
			if got := changeInt(t, events[index].Changes, "partitionsDropped"); got != 0 {
				t.Errorf("event %d dropped %d partitions, want 0", index, got)
			}
		}
		if remaining := countMaintenanceRows(t, database, "dataset_quarantine",
			"dataset = ?", "auth_events"); remaining != 0 {
			t.Errorf("quarantine holds %d rows, want none", remaining)
		}
	})

	t.Run("no configured pipelines", func(t *testing.T) {
		database, store := newMaintenanceFixture(t)
		counting := &countingExpireStore{Store: store}
		loop := newMaintenanceLoop(t, database, config.Files{}, counting)

		if err := loop.maintain(context.Background()); err != nil {
			t.Fatalf("maintain: %v", err)
		}
		if counting.calls != 0 {
			t.Errorf("Expire calls without configured pipelines = %d, want 0", counting.calls)
		}
	})
}

func TestMaintenanceDeletesProposalsInBatches(t *testing.T) {
	previous := deleteBatchRows
	deleteBatchRows = 2
	t.Cleanup(func() { deleteBatchRows = previous })

	database, store := newMaintenanceFixture(t)
	now := time.Now().UTC()
	runID := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-30*time.Minute), now.Add(-20*time.Minute))
	for index := range 5 {
		insertMaintenanceProposal(t, database, runID, fmt.Sprintf("proposal-%d", index),
			now.Add(-40*24*time.Hour))
	}
	loop := newMaintenanceLoop(t, database, config.Files{}, store)

	if err := loop.maintain(context.Background()); err != nil {
		t.Fatalf("maintain: %v", err)
	}
	var counts []int64
	for _, event := range maintenanceEvents(t, database, rowsDeletedEvent) {
		if event.TargetID != proposalTable {
			continue
		}
		counts = append(counts, changeInt(t, event.Changes, "rowCount"))
	}
	if !slices.Equal(counts, []int64{2, 2, 1}) {
		t.Errorf("proposal batches = %v, want [2 2 1]", counts)
	}
	if remaining := countMaintenanceRows(t, database, proposalTable, ""); remaining != 0 {
		t.Errorf("%s holds %d rows, want none", proposalTable, remaining)
	}

	if err := loop.maintain(context.Background()); err != nil {
		t.Fatalf("second maintain: %v", err)
	}
	var again int
	for _, event := range maintenanceEvents(t, database, rowsDeletedEvent) {
		if event.TargetID == proposalTable {
			again++
		}
	}
	if again != 3 {
		t.Errorf("rows_deleted events for proposals after an empty batch = %d, want 3", again)
	}
}

func TestMaintenanceRetentionRules(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	registerMaintenanceDataset(t, database, store, "auth_events", 72*time.Hour)
	now := time.Now().UTC()

	recentRun := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-30*time.Minute), now.Add(-20*time.Minute))
	expiredProposal := insertMaintenanceProposal(t, database, recentRun, "proposal-expired",
		now.Add(-31*24*time.Hour))
	keptProposal := insertMaintenanceProposal(t, database, recentRun, "proposal-kept",
		now.Add(-29*24*time.Hour))

	oldRun := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-100*24*time.Hour), now.Add(-100*24*time.Hour))
	oldRunProposal := insertMaintenanceProposal(t, database, oldRun, "proposal-old-run",
		now.Add(-29*24*time.Hour))

	oldRunWithOccurrence := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-101*24*time.Hour), now.Add(-100*24*time.Hour))
	occurrenceProposal := insertMaintenanceProposal(t, database, oldRunWithOccurrence,
		"proposal-with-occurrence", now.Add(-29*24*time.Hour))
	alertID := insertMaintenanceAlert(t, database, "alert-with-occurrence",
		now.Add(-100*24*time.Hour))
	insertMaintenanceOccurrence(t, database, alertID, oldRunWithOccurrence,
		now.Add(-100*24*time.Hour))

	yesterdayRun := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-25*time.Hour), now.Add(-24*time.Hour))

	oldPipelineRun := insertMaintenancePipelineRun(t, database, "auth_events", "OK",
		now.Add(-100*24*time.Hour))
	runningPipelineRun := insertMaintenancePipelineRun(t, database, "auth_events", "RUNNING",
		now.Add(-100*24*time.Hour))
	yesterdayPipelineRun := insertMaintenancePipelineRun(t, database, "auth_events", "OK",
		now.Add(-24*time.Hour))

	loop := newMaintenanceLoop(t, database, config.Files{}, store)
	if err := loop.maintain(context.Background()); err != nil {
		t.Fatalf("maintain: %v", err)
	}

	if maintenanceRowExists(t, database, proposalTable, expiredProposal) {
		t.Error("maintenance kept a proposal older than 30 days")
	}
	if !maintenanceRowExists(t, database, proposalTable, keptProposal) {
		t.Error("maintenance deleted a proposal inside 30 days")
	}
	if maintenanceRowExists(t, database, detectionRunTable, oldRun) {
		t.Error("maintenance kept an old detection run without occurrences")
	}
	if maintenanceRowExists(t, database, proposalTable, oldRunProposal) {
		t.Error("maintenance kept the proposal of a deleted detection run")
	}
	if !maintenanceRowExists(t, database, detectionRunTable, oldRunWithOccurrence) {
		t.Error("maintenance deleted a detection run an alert occurrence references")
	}
	if !maintenanceRowExists(t, database, proposalTable, occurrenceProposal) {
		t.Error("maintenance deleted the proposal of a retained detection run")
	}
	if !maintenanceRowExists(t, database, detectionRunTable, yesterdayRun) {
		t.Error("maintenance deleted a detection run inside 90 days")
	}
	if maintenanceRowExists(t, database, "pipeline_runs", oldPipelineRun) {
		t.Error("maintenance kept an old finished pipeline run")
	}
	if !maintenanceRowExists(t, database, "pipeline_runs", runningPipelineRun) {
		t.Error("maintenance deleted a RUNNING pipeline run")
	}
	if !maintenanceRowExists(t, database, "pipeline_runs", yesterdayPipelineRun) {
		t.Error("maintenance deleted a pipeline run inside 90 days")
	}

	completed := maintenanceEvents(t, database, maintenanceCompletedEvent)
	if len(completed) != 1 {
		t.Errorf("completed events = %d, want 1", len(completed))
	}
}

func TestMaintenanceKeepsProtectedRows(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	now := time.Now().UTC()
	old := now.Add(-2 * 365 * 24 * time.Hour)

	runID := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		old.Add(-time.Hour), old)
	alertID := insertMaintenanceAlert(t, database, "protected-alert", old)
	insertMaintenanceEvidence(t, database, alertID, old)
	insertMaintenanceOccurrence(t, database, alertID, runID, old)
	caseID := insertMaintenanceCase(t, database, old)
	insertMaintenanceCaseAlert(t, database, caseID, alertID, old)
	insertMaintenanceAuditEvent(t, database, "test.protected_event", old)

	loop := newMaintenanceLoop(t, database, config.Files{}, store)
	if err := loop.maintain(context.Background()); err != nil {
		t.Fatalf("maintain: %v", err)
	}

	for _, table := range []string{"alerts", "alert_evidence", "alert_occurrences", "cases"} {
		if count := countMaintenanceRows(t, database, table, ""); count != 1 {
			t.Errorf("%s holds %d rows after maintenance, want 1", table, count)
		}
	}
	if !maintenanceRowExists(t, database, detectionRunTable, runID) {
		t.Error("maintenance deleted the detection run an alert occurrence references")
	}
	if !maintenanceRowExists(t, database, "cases", caseID) {
		t.Error("maintenance deleted the case of the retained alert")
	}
	if exists := countMaintenanceRows(t, database, "audit_events",
		"event_name = ?", "test.protected_event"); exists != 1 {
		t.Error("maintenance deleted an old audit event")
	}
	if completed := maintenanceEvents(t, database, maintenanceCompletedEvent); len(completed) != 1 {
		t.Errorf("completed events = %d, want 1", len(completed))
	}
}

func TestMaintenanceFailureIsolationAndCompletedTotals(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	registerMaintenanceDataset(t, database, store, "auth_events", 72*time.Hour)
	now := time.Now().UTC()

	recentRun := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-30*time.Minute), now.Add(-20*time.Minute))
	expiredProposal := insertMaintenanceProposal(t, database, recentRun, "proposal-expired",
		now.Add(-40*24*time.Hour))
	oldRun := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-100*24*time.Hour), now.Add(-100*24*time.Hour))
	oldRunProposal := insertMaintenanceProposal(t, database, oldRun, "proposal-old-run",
		now.Add(-101*24*time.Hour))
	oldPipelineRun := insertMaintenancePipelineRun(t, database, "auth_events", "OK",
		now.Add(-100*24*time.Hour))

	failing := &failingExpireStore{Store: store, err: errors.New("expire failed")}
	files := maintenanceFiles(72*time.Hour, "auth_events")
	loop := newMaintenanceLoop(t, database, files, failing)
	if err := loop.maintain(context.Background()); err == nil {
		t.Fatal("maintain with a failing Expire returned no error")
	}
	if maintenanceRowExists(t, database, proposalTable, expiredProposal) {
		t.Error("maintenance kept an expired proposal when dataset expiry failed")
	}
	if maintenanceRowExists(t, database, detectionRunTable, oldRun) {
		t.Error("maintenance kept an old detection run when dataset expiry failed")
	}
	if maintenanceRowExists(t, database, proposalTable, oldRunProposal) {
		t.Error("maintenance kept an old run's proposal when dataset expiry failed")
	}
	if maintenanceRowExists(t, database, "pipeline_runs", oldPipelineRun) {
		t.Error("maintenance kept an old pipeline run when dataset expiry failed")
	}
	if count := countMaintenanceRows(t, database, "audit_events",
		"event_name = ?", maintenanceCompletedEvent); count != 0 {
		t.Errorf("completed events after a failed step = %d, want none", count)
	}

	// A second run with a healthy store leaves nothing behind for the failed
	// steps and writes the completed event with this run's totals.
	for index := range 2 {
		insertMaintenanceProposal(t, database, recentRun, fmt.Sprintf("proposal-next-%d", index),
			now.Add(-40*24*time.Hour))
	}
	nextRun := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-102*24*time.Hour), now.Add(-100*24*time.Hour))
	insertMaintenanceProposal(t, database, nextRun, "proposal-next-run", now.Add(-101*24*time.Hour))
	insertMaintenancePipelineRun(t, database, "auth_events", "OK", now.Add(-100*24*time.Hour))
	insertMaintenancePipelineRun(t, database, "auth_events", "FAILED", now.Add(-100*24*time.Hour))
	insertMaintenanceQuarantineRows(t, database, "auth_events", 1)

	healthy := newMaintenanceLoop(t, database, files, store)
	if err := healthy.maintain(context.Background()); err != nil {
		t.Fatalf("maintain with a healthy store: %v", err)
	}

	completed := maintenanceEvents(t, database, maintenanceCompletedEvent)
	if len(completed) != 1 {
		t.Fatalf("completed events = %d, want exactly 1", len(completed))
	}
	tables := changeMap(t, completed[0].Changes, "tables")
	if got := changeInt(t, tables, proposalTable); got != 3 {
		t.Errorf("completed proposals = %d, want 3", got)
	}
	if got := changeInt(t, tables, detectionRunTable); got != 1 {
		t.Errorf("completed detection runs = %d, want 1", got)
	}
	if got := changeInt(t, tables, pipelineRunTable); got != 2 {
		t.Errorf("completed pipeline runs = %d, want 2", got)
	}
	datasets := changeMap(t, completed[0].Changes, "datasets")
	expired, found := datasets["auth_events"].(map[string]any)
	if !found {
		t.Fatalf("completed datasets = %v, want auth_events", datasets)
	}
	if got := changeInt(t, expired, "quarantineRowsDeleted"); got != 1 {
		t.Errorf("completed quarantine rows deleted = %d, want 1", got)
	}
}

func TestMaintenanceRetriesAnHourAfterFailure(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	registerMaintenanceDataset(t, database, store, "auth_events", 72*time.Hour)
	failing := &failingExpireStore{Store: store, err: errors.New("expire failed")}
	loop := newMaintenanceLoop(t, database, maintenanceFiles(72*time.Hour, "auth_events"), failing)
	ctx := context.Background()

	if err := loop.Tick(ctx); err != nil {
		t.Fatalf("first tick: %v", err)
	}
	loop.waiter.Wait()
	if failing.calls != 1 {
		t.Fatalf("Expire calls after the first tick = %d, want 1", failing.calls)
	}

	if err := loop.Tick(ctx); err != nil {
		t.Fatalf("second tick: %v", err)
	}
	loop.waiter.Wait()
	if failing.calls != 1 {
		t.Errorf("Expire calls within the hour = %d, want 1", failing.calls)
	}

	loop.mutex.Lock()
	loop.lastMaintenanceAttempt = time.Now().Add(-2 * maintenanceRetry)
	loop.mutex.Unlock()
	if err := loop.Tick(ctx); err != nil {
		t.Fatalf("tick after the retry interval: %v", err)
	}
	loop.waiter.Wait()
	if failing.calls != 2 {
		t.Errorf("Expire calls after the retry interval = %d, want 2", failing.calls)
	}
}

func TestMaintenanceSkipsUnknownDatasets(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	loop := newMaintenanceLoop(t, database, maintenanceFiles(72*time.Hour, "never_written"), store)

	if err := loop.maintain(context.Background()); err != nil {
		t.Fatalf("maintain with a configured dataset that was never written: %v", err)
	}
	if completed := maintenanceEvents(t, database, maintenanceCompletedEvent); len(completed) != 1 {
		t.Errorf("completed events = %d, want 1", len(completed))
	}
}

func TestMaintenanceStopsBetweenBatches(t *testing.T) {
	previous := deleteBatchRows
	deleteBatchRows = 1
	t.Cleanup(func() { deleteBatchRows = previous })

	database, store := newMaintenanceFixture(t)
	now := time.Now().UTC()
	runID := insertMaintenanceDetectionRun(t, database, "bruteforce-login",
		now.Add(-30*time.Minute), now.Add(-20*time.Minute))
	for index := range 3 {
		insertMaintenanceProposal(t, database, runID, fmt.Sprintf("proposal-%d", index),
			now.Add(-40*24*time.Hour))
	}
	loop := newMaintenanceLoop(t, database, config.Files{}, store)
	loop.stop()

	if err := loop.maintain(context.Background()); !errors.Is(err, errMaintenanceStopped) {
		t.Fatalf("maintain after stop = %v, want errMaintenanceStopped", err)
	}
	if remaining := countMaintenanceRows(t, database, proposalTable, ""); remaining != 3 {
		t.Errorf("%s holds %d rows after a stopped maintain, want 3", proposalTable, remaining)
	}
	if completed := countMaintenanceRows(t, database, "audit_events",
		"event_name = ?", maintenanceCompletedEvent); completed != 0 {
		t.Errorf("completed events after a stopped maintain = %d, want none", completed)
	}
}

func TestMaintenanceExpiresOnlyShadowProposals(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	now := time.Now().UTC()
	shadowRun := insertMaintenanceDetectionRunWithMode(t, database, "bruteforce-login", "SHADOW",
		now.Add(-30*time.Minute), now.Add(-20*time.Minute))
	enabledRun := insertMaintenanceDetectionRunWithMode(t, database, "bruteforce-login", "ENABLED",
		now.Add(-31*time.Minute), now.Add(-21*time.Minute))
	shadowProposal := insertMaintenanceProposal(t, database, shadowRun, "proposal-shadow",
		now.Add(-31*24*time.Hour))
	enabledProposal := insertMaintenanceProposal(t, database, enabledRun, "proposal-enabled",
		now.Add(-31*24*time.Hour))

	loop := newMaintenanceLoop(t, database, config.Files{}, store)
	if err := loop.maintain(context.Background()); err != nil {
		t.Fatalf("maintain: %v", err)
	}
	if maintenanceRowExists(t, database, proposalTable, shadowProposal) {
		t.Error("maintenance kept a 31-day-old shadow proposal")
	}
	if !maintenanceRowExists(t, database, proposalTable, enabledProposal) {
		t.Error("maintenance deleted a 31-day-old proposal of an ENABLED run")
	}
}

func TestMaintenanceUsesTheStoreCutoff(t *testing.T) {
	database, store := newMaintenanceFixture(t)
	registerMaintenanceDataset(t, database, store, "auth_events", 72*time.Hour)
	insertMaintenanceQuarantineRows(t, database, "auth_events", 1)
	files := maintenanceFiles(24*time.Hour, "auth_events")
	loop := newMaintenanceLoop(t, database, files, store)
	now := time.Now().UTC()

	totals := maintenanceTotals{datasets: make(map[string]dataset.ExpireResult)}
	if err := loop.expireDataset(context.Background(), "auth_events", now, &totals); err != nil {
		t.Fatalf("expireDataset: %v", err)
	}
	events := maintenanceEvents(t, database, datasetExpiredEvent)
	if len(events) != 1 {
		t.Fatalf("dataset_expired events = %d, want 1", len(events))
	}
	want := now.Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	if got, _ := events[0].Changes["olderThan"].(string); got != want {
		t.Errorf("olderThan = %q, want the stored-retention cutoff %q", got, want)
	}
}

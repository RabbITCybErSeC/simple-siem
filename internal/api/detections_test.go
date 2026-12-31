package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/detections"
	"github.com/RabbITCybErSeC/simple-siem/internal/api"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"gorm.io/gorm"
)

const (
	positiveFixturePath   = "../../detections/bruteforcelogin/testdata/positive.json"
	codeStateConflictName = "STATE_CONFLICT"
)

// testFixtureManifestTemplate is the manifest the fixture-test cases share.
const testFixtureManifestTemplate = `id: %s
version: 1.0.0
name: %s
severity: HIGH
inputs:
  - dataset: auth_events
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

func testFixtureManifest(id, name string) []byte {
	return []byte(fmt.Sprintf(testFixtureManifestTemplate, id, name))
}

func insertRuntimeDetectionRun(t *testing.T, fixture *runtimeFixture, windowStart, startedAt time.Time) string {
	t.Helper()
	var runID string
	err := fixture.db.Raw(`
		INSERT INTO detection_runs (detection_id, detection_version, status,
		                            window_start, window_end, revision, rows_read,
		                            proposals, mode, trigger, started_at, finished_at)
		VALUES (?, '1.0.0', 'OK', ?, ?, 1, 0, 1, 'SHADOW', 'MANUAL', ?, ?)
		RETURNING id::text`,
		runtimeDetectionID, windowStart, windowStart.Add(15*time.Minute),
		startedAt, startedAt.Add(1500*time.Millisecond)).Scan(&runID).Error
	if err != nil {
		t.Fatalf("insert detection run: %v", err)
	}
	return runID
}

func TestDetectionReads(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader)

	t.Run("reports an inactive detection", func(t *testing.T) {
		registry, err := detection.ValidateRegistrations(detections.All, config.Files{})
		if err != nil {
			t.Fatalf("ValidateRegistrations without files: %v", err)
		}
		dependencies := fixture.dependencies
		dependencies.Registry = registry
		router := api.NewRouter(dependencies)

		response := sendJSONWithHeaders(router, http.MethodGet,
			"/api/v1/detections/"+runtimeDetectionID, bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET inactive detection = %d: %s", response.Code, response.Body)
		}
		var item map[string]any
		decodeJSON(t, response, &item)
		if item["inactiveReason"] == nil {
			t.Error("inactive detection inactiveReason = nil, want the registry warning")
		}
		if item["health"] != "WAITING_FOR_INPUT" {
			t.Errorf("inactive detection health = %v, want WAITING_FOR_INPUT", item["health"])
		}
		if item["running"] != false {
			t.Errorf("inactive detection running = %v, want false", item["running"])
		}
		if item["windowWatermark"] != nil {
			t.Errorf("inactive detection windowWatermark = %v, want null", item["windowWatermark"])
		}
		if item["consecutiveFailures"] != float64(0) {
			t.Errorf("inactive detection consecutiveFailures = %v, want 0", item["consecutiveFailures"])
		}
		inputs := item["inputs"].([]any)
		if watermark := inputs[0].(map[string]any)["watermark"]; watermark != nil {
			t.Errorf("inactive detection input watermark = %v, want null", watermark)
		}
		if steps, ok := item["analystSteps"].([]any); !ok || len(steps) == 0 {
			t.Errorf("inactive detection analystSteps = %v, want the manifest steps", item["analystSteps"])
		}
		if tags, ok := item["accessTags"].([]any); !ok || len(tags) != 1 || tags[0] != "identity" {
			t.Errorf("inactive detection accessTags = %v, want [identity]", item["accessTags"])
		}
	})

	t.Run("serves a detection with its runtime state", func(t *testing.T) {
		base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		registerRuntimeDataset(t, fixture, base, base.Add(-10*time.Minute))

		noRun := sendJSONWithHeaders(fixture.router, http.MethodGet,
			"/api/v1/detections/"+runtimeDetectionID, bearer(fixture.token(t, roleReader)), "")
		if noRun.Code != http.StatusOK {
			t.Fatalf("GET /detections/%s = %d: %s", runtimeDetectionID, noRun.Code, noRun.Body)
		}
		var noRunItem map[string]any
		decodeJSON(t, noRun, &noRunItem)
		if noRunItem["lastRun"] != nil {
			t.Errorf("detection lastRun before any run = %v, want null", noRunItem["lastRun"])
		}
		if noRunItem["status"] != "ENABLED" {
			t.Errorf("detection status without a runtime row = %v, want ENABLED", noRunItem["status"])
		}

		if err := fixture.db.Exec(
			"INSERT INTO detection_runtime (detection_id, status) VALUES (?, 'SHADOW')",
			runtimeDetectionID,
		).Error; err != nil {
			t.Fatalf("insert runtime row: %v", err)
		}
		runID := insertRuntimeDetectionRun(t, fixture, base.Add(-time.Hour), base.Add(-50*time.Minute))

		response := sendJSONWithHeaders(fixture.router, http.MethodGet, "/api/v1/detections",
			bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET /detections = %d: %s", response.Code, response.Body)
		}
		var list struct {
			Data []map[string]any `json:"data"`
		}
		decodeJSON(t, response, &list)
		if len(list.Data) != 1 {
			t.Fatalf("GET /detections data = %d items, want 1", len(list.Data))
		}
		item := list.Data[0]
		assertJSONKeys(t, item, detectionItemKeys)
		if item["id"] != runtimeDetectionID || item["name"] != "Brute force followed by a successful login" ||
			item["severity"] != "HIGH" || item["status"] != "SHADOW" || item["activeVersion"] != "1.0.0" {
			t.Errorf("detection item = %v, want the manifest and SHADOW runtime status", item)
		}
		if item["description"] == "" || item["owner"] != "secops" {
			t.Errorf("detection description/owner = %v/%v, want manifest metadata", item["description"], item["owner"])
		}
		if item["riskDescription"] != "A successful login after repeated failures may indicate account takeover." {
			t.Errorf("detection riskDescription = %v, want the manifest risk", item["riskDescription"])
		}
		if steps, ok := item["analystSteps"].([]any); !ok || len(steps) != 3 {
			t.Errorf("detection analystSteps = %v, want three steps", item["analystSteps"])
		}
		if tags, ok := item["accessTags"].([]any); !ok || len(tags) != 1 || tags[0] != "identity" {
			t.Errorf("detection accessTags = %v, want [identity]", item["accessTags"])
		}
		if attack, ok := item["tags"].([]any); !ok || len(attack) != 1 || attack[0] != "attack.t1110" {
			t.Errorf("detection tags = %v, want [attack.t1110]", item["tags"])
		}
		if item["health"] != "OK" {
			t.Errorf("detection health = %v, want OK with a ready input", item["health"])
		}
		if item["running"] != false {
			t.Errorf("detection running = %v, want false", item["running"])
		}
		if item["consecutiveFailures"] != float64(0) {
			t.Errorf("detection consecutiveFailures = %v, want 0", item["consecutiveFailures"])
		}
		if item["windowWatermark"] != base.Add(-10*time.Minute).Format(time.RFC3339) {
			t.Errorf("detection windowWatermark = %v, want the input watermark", item["windowWatermark"])
		}
		if item["inactiveReason"] != nil {
			t.Errorf("detection inactiveReason = %v, want null", item["inactiveReason"])
		}
		schedule, ok := item["schedule"].(map[string]any)
		if !ok {
			t.Fatalf("detection schedule = %v, want an object", item["schedule"])
		}
		assertJSONKeys(t, schedule, detectionScheduleKeys)
		if schedule["every"] != "5m" || schedule["window"] != "15m" {
			t.Errorf("detection schedule = %v, want 5m/15m", schedule)
		}
		inputs, ok := item["inputs"].([]any)
		if !ok || len(inputs) != 1 {
			t.Fatalf("detection inputs = %v, want one input", item["inputs"])
		}
		input := inputs[0].(map[string]any)
		assertJSONKeys(t, input, detectionInputKeys)
		if input["dataset"] != runtimeDataset || input["watermark"] != base.Add(-10*time.Minute).Format(time.RFC3339) {
			t.Errorf("detection input = %v, want auth_events with its watermark", input)
		}
		lastRun, ok := item["lastRun"].(map[string]any)
		if !ok {
			t.Fatalf("detection lastRun = %v, want an object", item["lastRun"])
		}
		assertJSONKeys(t, lastRun, detectionRunKeys)
		if lastRun["id"] != runID || lastRun["status"] != "OK" || lastRun["mode"] != "SHADOW" ||
			lastRun["trigger"] != "MANUAL" || lastRun["proposals"] != float64(1) || lastRun["durationMs"] != float64(1500) {
			t.Errorf("detection lastRun = %v, want the inserted run", lastRun)
		}
		if lastRun["startedAt"] != base.Add(-50*time.Minute).Format(time.RFC3339) ||
			lastRun["finishedAt"] != base.Add(-50*time.Minute).Add(1500*time.Millisecond).Format(time.RFC3339) {
			t.Errorf("detection lastRun times = %v/%v, want started/finished", lastRun["startedAt"], lastRun["finishedAt"])
		}
		alerting, ok := item["alerting"].(map[string]any)
		if !ok {
			t.Fatalf("detection alerting = %v, want an object", item["alerting"])
		}
		assertJSONKeys(t, alerting, detectionAlertingKeys)
		if alerting["mode"] != "MERGE" || alerting["coalesceWindow"] != "2h" || alerting["maxAlertSpan"] != "24h" {
			t.Errorf("detection alerting = %v, want MERGE/2h/24h", alerting)
		}
	})

	t.Run("rejects unknown ids and query parameters", func(t *testing.T) {
		unknown := sendJSONWithHeaders(fixture.router, http.MethodGet, "/api/v1/detections/missing",
			bearer(fixture.token(t, roleReader)), "")
		if unknown.Code != http.StatusNotFound {
			t.Errorf("GET /detections/missing = %d, want 404", unknown.Code)
		}
		extra := sendJSONWithHeaders(fixture.router, http.MethodGet, "/api/v1/detections?limit=1",
			bearer(fixture.token(t, roleReader)), "")
		if extra.Code != http.StatusBadRequest {
			t.Errorf("GET /detections?limit=1 = %d, want 400", extra.Code)
		}
	})
}

type detectionRunBody struct {
	ID                    string  `json:"id"`
	Status                string  `json:"status"`
	Mode                  string  `json:"mode"`
	Trigger               string  `json:"trigger"`
	WindowStart           string  `json:"windowStart"`
	WindowEnd             string  `json:"windowEnd"`
	Revision              int     `json:"revision"`
	RowsRead              int     `json:"rowsRead"`
	Proposals             int     `json:"proposals"`
	AlertsCreated         int     `json:"alertsCreated"`
	AlertsMerged          int     `json:"alertsMerged"`
	ProposalsDeduplicated int     `json:"proposalsDeduplicated"`
	DurationMs            int64   `json:"durationMs"`
	Error                 *string `json:"error"`
}

func registerDetectionDataset(t *testing.T, fixture *runtimeFixture, watermark time.Time) {
	t.Helper()
	ctx := context.Background()
	err := fixture.db.Transaction(func(transaction *gorm.DB) error {
		return fixture.dependencies.Datasets.RegisterDataset(ctx, transaction, dataset.Dataset{
			Name:            runtimeDataset,
			PipelineID:      runtimePipelineID,
			Retention:       365 * 24 * time.Hour,
			AllowedLateness: 0,
		})
	})
	if err != nil {
		t.Fatalf("register dataset: %v", err)
	}
	if err := fixture.db.Exec(
		"UPDATE datasets SET fetch_watermark = ?, dataset_watermark = ? WHERE name = ?",
		watermark, watermark, runtimeDataset,
	).Error; err != nil {
		t.Fatalf("set watermarks: %v", err)
	}
}

// detectionDependencies swaps in a test registry and a runner that shares it,
// so a route and its runner agree on the detection catalog.
func detectionDependencies(fixture *runtimeFixture, registry detection.Registry) api.Dependencies {
	dependencies := fixture.dependencies
	dependencies.Registry = registry
	dependencies.Detections = &detection.Runner{
		Database: fixture.db,
		Store:    fixture.dependencies.Datasets,
		Registry: registry,
		Logger:   fixture.dependencies.Logger,
	}
	return dependencies
}

func writePositiveDetectionRecords(t *testing.T, fixture *runtimeFixture, windowEnd time.Time) {
	t.Helper()
	data, err := os.ReadFile(positiveFixturePath)
	if err != nil {
		t.Fatalf("read positive fixture: %v", err)
	}
	fixtureData, err := detection.ParseFixture(data)
	if err != nil {
		t.Fatalf("ParseFixture: %v", err)
	}
	err = fixture.db.Transaction(func(transaction *gorm.DB) error {
		return fixture.dependencies.Datasets.WriteBatch(context.Background(), transaction, runtimeDataset, dataset.Batch{
			RunID:          "api-runtime-test",
			Records:        fixtureData.Datasets[runtimeDataset],
			FetchWatermark: windowEnd,
		})
	})
	if err != nil {
		t.Fatalf("write positive records: %v", err)
	}
}

func detectionRunModeBody(start, end time.Time, mode string) string {
	return fmt.Sprintf(`{"window":{"start":%q,"end":%q},"mode":%q}`,
		start.Format(time.RFC3339), end.Format(time.RFC3339), mode)
}

func detectionRunAuditMode(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var mode string
	if err := db.Raw(`
		SELECT changes->>'mode' FROM audit_events
		WHERE event_name = 'simple_siem.detection.run_requested'
		ORDER BY created_at DESC LIMIT 1`).Scan(&mode).Error; err != nil {
		t.Fatalf("read the detection run audit event: %v", err)
	}
	return mode
}

// detectionRunRejected reads the newest run_rejected event of the test
// detection and returns its outcome and reason.
func detectionRunRejected(t *testing.T, db *gorm.DB) (outcome, reason string) {
	t.Helper()
	err := db.Raw(`
		SELECT event_outcome, changes->>'reason'
		FROM audit_events
		WHERE event_name = 'simple_siem.detection.run_rejected'
		  AND event_category = 'DETECTION'
		  AND target_type = 'DETECTION'
		  AND target_id = ?
		  AND action = 'run'
		ORDER BY id DESC
		LIMIT 1`, runtimeDetectionID).Row().Scan(&outcome, &reason)
	if err != nil {
		t.Fatalf("read the rejected detection run event: %v", err)
	}
	return outcome, reason
}

// permissionDenialOccurrences sums the collapsed permission-denial counters.
func permissionDenialOccurrences(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var count int64
	err := db.Raw(`
		SELECT COALESCE(sum(occurrence_count), 0)
		FROM audit_event_counters
		WHERE event_name = 'simple_siem.auth.permission_denied'`).Scan(&count).Error
	if err != nil {
		t.Fatalf("count permission denial occurrences: %v", err)
	}
	return count
}

func TestDetectionReadinessAndFailures(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader)
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)

	read := func(t *testing.T) map[string]any {
		t.Helper()
		response := sendJSONWithHeaders(fixture.router, http.MethodGet,
			"/api/v1/detections/"+runtimeDetectionID, bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET detection = %d: %s", response.Code, response.Body)
		}
		var item map[string]any
		decodeJSON(t, response, &item)
		return item
	}

	withoutInput := read(t)
	if withoutInput["health"] != "WAITING_FOR_INPUT" {
		t.Errorf("health without input = %v, want WAITING_FOR_INPUT", withoutInput["health"])
	}
	if withoutInput["windowWatermark"] != nil {
		t.Errorf("windowWatermark without input = %v, want null", withoutInput["windowWatermark"])
	}
	if withoutInput["lastRun"] != nil {
		t.Errorf("lastRun without runs = %v, want null", withoutInput["lastRun"])
	}

	registerRuntimeDataset(t, fixture, base, base)
	ready := read(t)
	if ready["health"] != "OK" {
		t.Errorf("health with ready input = %v, want OK", ready["health"])
	}
	if ready["windowWatermark"] != base.Format(time.RFC3339) {
		t.Errorf("windowWatermark with ready input = %v, want %s", ready["windowWatermark"], base.Format(time.RFC3339))
	}

	failedAt := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	if err := fixture.db.Exec(`
		INSERT INTO detection_runs (detection_id, detection_version, status,
		                            window_start, window_end, revision, rows_read,
		                            proposals, mode, trigger, error, started_at, finished_at)
		VALUES (?, '1.0.0', 'FAILED', ?, ?, 1, 0, 0, 'ENABLED', 'SCHEDULED', 'detection evaluation failed', ?, ?)`,
		runtimeDetectionID, base.Add(5*time.Minute), base.Add(20*time.Minute),
		failedAt, failedAt.Add(time.Second)).Error; err != nil {
		t.Fatalf("insert failed scheduled run: %v", err)
	}
	failing := read(t)
	if failing["health"] != "FAILING" {
		t.Errorf("health with a failed scheduled window = %v, want FAILING", failing["health"])
	}
	if failing["consecutiveFailures"] != float64(1) {
		t.Errorf("consecutiveFailures = %v, want 1", failing["consecutiveFailures"])
	}
	lastRun, ok := failing["lastRun"].(map[string]any)
	if !ok || lastRun["status"] != "FAILED" || lastRun["trigger"] != "SCHEDULED" || lastRun["mode"] != "ENABLED" {
		t.Errorf("lastRun after a failed run = %v, want the recorded FAILED run", failing["lastRun"])
	}
	if failing["status"] != "ENABLED" {
		t.Errorf("mode after a failed run = %v, want ENABLED distinct from health", failing["status"])
	}
}

func TestDetectionRunningIsSeparateFromModeAndLastRun(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader)
	manifest := testFixtureManifest("blocking-read", "Blocking read")
	parsed, err := config.ParseDetectionManifest(manifest)
	if err != nil {
		t.Fatalf("ParseDetectionManifest: %v", err)
	}
	logic := &blockingFixtureDetection{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	registration := detection.Registration{Manifest: manifest, Logic: logic}
	registry := detection.Registry{
		Manifests:     map[string]config.DetectionManifest{parsed.ID: parsed},
		Registrations: map[string]detection.Registration{parsed.ID: registration},
		Inactive:      map[string]string{},
	}
	dependencies := detectionDependencies(fixture, registry)
	router := api.NewRouter(dependencies)
	windowEnd := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	registerDetectionDataset(t, fixture, windowEnd)
	priorStart := windowEnd.Add(-time.Hour)
	var priorRunID string
	if err := fixture.db.Raw(`
		INSERT INTO detection_runs (detection_id, detection_version, status,
		                            window_start, window_end, revision, rows_read,
		                            proposals, mode, trigger, started_at, finished_at)
		VALUES (?, '1.0.0', 'OK', ?, ?, 1, 0, 0, 'ENABLED', 'SCHEDULED', ?, ?)
		RETURNING id::text`,
		parsed.ID, priorStart, priorStart.Add(15*time.Minute),
		priorStart, priorStart.Add(time.Second)).Scan(&priorRunID).Error; err != nil {
		t.Fatalf("insert prior run: %v", err)
	}
	if err := fixture.db.Exec(
		"INSERT INTO detection_runtime (detection_id, status) VALUES (?, 'DISABLED')", parsed.ID,
	).Error; err != nil {
		t.Fatalf("disable detection: %v", err)
	}

	finished := make(chan error, 1)
	go func() {
		_, runErr := dependencies.Detections.RunWindow(context.Background(), registration,
			windowEnd, detection.RunOptions{})
		finished <- runErr
	}()
	select {
	case <-logic.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the blocking detection did not start")
	}

	read := func(t *testing.T) map[string]any {
		t.Helper()
		response := sendJSONWithHeaders(router, http.MethodGet,
			"/api/v1/detections/"+parsed.ID, bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET running detection = %d: %s", response.Code, response.Body)
		}
		var item map[string]any
		decodeJSON(t, response, &item)
		return item
	}
	during := read(t)
	if during["running"] != true {
		t.Errorf("running during evaluation = %v, want true", during["running"])
	}
	if during["status"] != "DISABLED" {
		t.Errorf("mode during evaluation = %v, want DISABLED distinct from running", during["status"])
	}
	duringLast, ok := during["lastRun"].(map[string]any)
	if !ok || duringLast["id"] != priorRunID || duringLast["status"] != "OK" {
		t.Errorf("lastRun during evaluation = %v, want the prior completed run %s", during["lastRun"], priorRunID)
	}

	close(logic.release)
	if err := <-finished; err != nil {
		t.Fatalf("RunWindow() error = %v", err)
	}
	after := read(t)
	if after["running"] != false {
		t.Errorf("running after evaluation = %v, want false", after["running"])
	}
	afterLast, ok := after["lastRun"].(map[string]any)
	if !ok || afterLast["id"] == priorRunID || afterLast["status"] != "OK" {
		t.Errorf("lastRun after evaluation = %v, want the newly completed run", after["lastRun"])
	}
	if afterLast["mode"] != "SHADOW" {
		t.Errorf("completed run mode = %v, want SHADOW recorded for a disabled detection", afterLast["mode"])
	}
}

func TestDetectionRuns(t *testing.T) {
	fixture := newRuntimeFixture(t, roleSecurity, roleAnalyst)
	windowEnd := time.Date(2026, 5, 11, 10, 15, 0, 0, time.UTC)
	windowStart := windowEnd.Add(-15 * time.Minute)
	windowBody := runBody(windowStart, windowEnd)

	t.Run("rejects invalid windows and modes", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
		tests := []struct {
			name string
			body string
		}{
			{name: "missing window", body: `{}`},
			{name: "fractional second", body: fmt.Sprintf(`{"window":{"start":%q,"end":%q}}`,
				now.Add(500*time.Millisecond).Format(time.RFC3339Nano), now.Format(time.RFC3339))},
			{name: "non-UTC offset", body: runBody(now.Add(-15*time.Minute).In(time.FixedZone("CET", 3600)), now)},
			{name: "wrong window size", body: runBody(now.Add(-10*time.Minute), now)},
			{name: "invalid mode", body: detectionRunModeBody(now.Add(-15*time.Minute), now, "BOGUS")},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				response := sendJSONWithHeaders(fixture.router, http.MethodPost,
					"/api/v1/detections/"+runtimeDetectionID+"/runs", bearer(fixture.token(t, roleSecurity)), test.body)
				if response.Code != http.StatusBadRequest {
					t.Errorf("POST = %d, want 400: %s", response.Code, response.Body)
				}
			})
		}
		if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runs"); count != 0 {
			t.Errorf("detection runs = %d, want 0", count)
		}
		if count := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.detection.run_requested"); count != 0 {
			t.Errorf("audit events = %d, want 0", count)
		}

		unknown := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/detections/missing/runs", bearer(fixture.token(t, roleSecurity)), "{}")
		if unknown.Code != http.StatusNotFound {
			t.Errorf("POST unknown detection = %d, want 404: %s", unknown.Code, unknown.Body)
		}
		analyst := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/detections/"+runtimeDetectionID+"/runs", bearer(fixture.token(t, roleAnalyst)),
			windowBody)
		if analyst.Code != http.StatusForbidden {
			t.Errorf("POST as ANALYST = %d, want 403: %s", analyst.Code, analyst.Body)
		}
	})

	t.Run("rejects conflicts without recording a run", func(t *testing.T) {
		conflicts := []struct {
			name              string
			inactive          bool
			writeTimeout      time.Duration
			prepare           func(t *testing.T)
			body              string
			wantErrorCode     string
			wantMessage       string
			wantRejectOutcome string
			wantRejectReason  string
		}{
			{
				name:          "inactive detection",
				inactive:      true,
				body:          windowBody,
				wantErrorCode: codeStateConflictName,
			},
			{
				name:          "budget too long for a synchronous run",
				writeTimeout:  time.Second,
				body:          windowBody,
				wantErrorCode: codeStateConflictName,
				wantMessage:   "budget too long for a synchronous run; use simple-siem detect",
			},
			{
				name: "enabled run on a shadow detection",
				prepare: func(t *testing.T) {
					t.Helper()
					if err := fixture.db.Exec(
						"INSERT INTO detection_runtime (detection_id, status) VALUES (?, 'SHADOW')",
						runtimeDetectionID,
					).Error; err != nil {
						t.Fatalf("insert runtime row: %v", err)
					}
					t.Cleanup(func() {
						if err := fixture.db.Exec(
							"DELETE FROM detection_runtime WHERE detection_id = ?", runtimeDetectionID,
						).Error; err != nil {
							t.Errorf("delete runtime row: %v", err)
						}
					})
				},
				body:          detectionRunModeBody(windowStart, windowEnd, "ENABLED"),
				wantErrorCode: codeStateConflictName,
			},
			{
				name:              "input not ready",
				body:              windowBody,
				wantErrorCode:     codeStateConflictName,
				wantMessage:       runtimeDataset,
				wantRejectOutcome: "VALIDATION_FAILED",
				wantRejectReason:  "INPUT_NOT_READY",
			},
			{
				name: "window locked",
				prepare: func(t *testing.T) {
					t.Helper()
					registerDetectionDataset(t, fixture, windowEnd)
					key := runtimeDetectionID + "|" + windowStart.UTC().Format(time.RFC3339Nano) + "|" + windowEnd.UTC().Format(time.RFC3339Nano)
					transaction := fixture.db.Begin()
					if transaction.Error != nil {
						t.Fatalf("begin transaction: %v", transaction.Error)
					}
					if err := transaction.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", key).Error; err != nil {
						t.Fatalf("hold the window lock: %v", err)
					}
					t.Cleanup(func() { _ = transaction.Rollback() })
				},
				body:              windowBody,
				wantErrorCode:     "RUN_IN_PROGRESS",
				wantRejectOutcome: "SKIPPED",
				wantRejectReason:  "RUN_IN_PROGRESS",
			},
		}

		for _, test := range conflicts {
			t.Run(test.name, func(t *testing.T) {
				dependencies := fixture.dependencies
				if test.inactive {
					registry, err := detection.ValidateRegistrations(detections.All, config.Files{})
					if err != nil {
						t.Fatalf("ValidateRegistrations without files: %v", err)
					}
					dependencies.Registry = registry
				}
				if test.writeTimeout != 0 {
					dependencies.WriteTimeout = test.writeTimeout
				}
				router := api.NewRouter(dependencies)
				if test.prepare != nil {
					test.prepare(t)
				}
				requestedEvents := countRows(t, fixture.db,
					"SELECT count(*) FROM audit_events WHERE event_name = ?",
					"simple_siem.detection.run_requested")
				rejectedEvents := countRows(t, fixture.db,
					"SELECT count(*) FROM audit_events WHERE event_name = ?",
					"simple_siem.detection.run_rejected")

				response := sendJSONWithHeaders(router, http.MethodPost,
					"/api/v1/detections/"+runtimeDetectionID+"/runs", bearer(fixture.token(t, roleSecurity)), test.body)
				if response.Code != http.StatusConflict {
					t.Fatalf("POST = %d, want 409: %s", response.Code, response.Body)
				}
				var body struct {
					Error struct {
						Code    string `json:"code"`
						Message string `json:"message"`
					} `json:"error"`
				}
				decodeJSON(t, response, &body)
				if body.Error.Code != test.wantErrorCode {
					t.Errorf("error code = %q, want %q", body.Error.Code, test.wantErrorCode)
				}
				if test.wantMessage != "" && !strings.Contains(body.Error.Message, test.wantMessage) {
					t.Errorf("error message = %q, want it to contain %q", body.Error.Message, test.wantMessage)
				}
				if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runs"); count != 0 {
					t.Errorf("detection runs = %d, want 0", count)
				}
				if test.wantRejectReason == "" {
					return
				}
				if count := countRows(t, fixture.db,
					"SELECT count(*) FROM audit_events WHERE event_name = ?",
					"simple_siem.detection.run_requested"); count != requestedEvents+1 {
					t.Errorf("run_requested events = %d, want %d", count, requestedEvents+1)
				}
				if count := countRows(t, fixture.db,
					"SELECT count(*) FROM audit_events WHERE event_name = ?",
					"simple_siem.detection.run_rejected"); count != rejectedEvents+1 {
					t.Errorf("run_rejected events = %d, want %d", count, rejectedEvents+1)
				}
				outcome, reason := detectionRunRejected(t, fixture.db)
				if outcome != test.wantRejectOutcome || reason != test.wantRejectReason {
					t.Errorf("run_rejected outcome/reason = %q/%q, want %q/%q",
						outcome, reason, test.wantRejectOutcome, test.wantRejectReason)
				}
			})
		}
	})

	t.Run("requires detection:write for an enabled run", func(t *testing.T) {
		if err := fixture.db.Exec(
			"INSERT INTO role_permissions (role_name, permission) VALUES ('ANALYST', 'detection:run')",
		).Error; err != nil {
			t.Fatalf("grant ANALYST detection:run: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
		denials := permissionDenialOccurrences(t, fixture.db)

		response := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/detections/"+runtimeDetectionID+"/runs", bearer(fixture.token(t, roleAnalyst)),
			detectionRunModeBody(now.Add(-15*time.Minute), now, "ENABLED"))
		if response.Code != http.StatusForbidden {
			t.Fatalf("POST enabled without detection:write = %d, want 403: %s", response.Code, response.Body)
		}
		if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runs"); count != 0 {
			t.Errorf("detection runs = %d, want 0", count)
		}
		if count := permissionDenialOccurrences(t, fixture.db); count != denials+1 {
			t.Errorf("permission denial occurrences = %d, want %d", count, denials+1)
		}
	})

	t.Run("runs a shadow window", func(t *testing.T) {
		registerDetectionDataset(t, fixture, windowEnd)
		writePositiveDetectionRecords(t, fixture, windowEnd)
		auditEvents := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.detection.run_requested")

		response := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/detections/"+runtimeDetectionID+"/runs", bearer(fixture.token(t, roleSecurity)),
			windowBody)
		if response.Code != http.StatusOK {
			t.Fatalf("POST detection run = %d: %s", response.Code, response.Body)
		}
		var run detectionRunBody
		decodeJSON(t, response, &run)
		if run.ID == "" || run.Status != "OK" || run.Mode != "SHADOW" || run.Trigger != "MANUAL" {
			t.Errorf("run = %+v, want an OK shadow manual run", run)
		}
		if run.WindowStart != windowStart.Format(time.RFC3339) || run.WindowEnd != windowEnd.Format(time.RFC3339) {
			t.Errorf("run window = %s..%s, want the posted window", run.WindowStart, run.WindowEnd)
		}
		if run.Revision != 1 || run.RowsRead != 12 || run.Proposals != 1 {
			t.Errorf("run revision/rows/proposals = %d/%d/%d, want 1/12/1",
				run.Revision, run.RowsRead, run.Proposals)
		}
		if run.AlertsCreated != 0 || run.AlertsMerged != 0 || run.Error != nil {
			t.Errorf("run alerts/error = %d/%d/%v, want 0/0/nil", run.AlertsCreated, run.AlertsMerged, run.Error)
		}

		if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runs"); count != 1 {
			t.Errorf("detection runs = %d, want 1", count)
		}
		if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_proposals"); count != 1 {
			t.Errorf("detection proposals = %d, want 1", count)
		}
		if count := countRows(t, fixture.db, "SELECT count(*) FROM alerts"); count != 0 {
			t.Errorf("alerts = %d, want 0 for a shadow run", count)
		}
		if count := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.detection.run_requested"); count != auditEvents+1 {
			t.Errorf("detection run audit events = %d, want %d", count, auditEvents+1)
		}
		if mode := detectionRunAuditMode(t, fixture.db); mode != "SHADOW" {
			t.Errorf("audit mode = %q, want SHADOW", mode)
		}
	})
}

func positiveFixtureBytes(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(positiveFixturePath)
	if err != nil {
		t.Fatalf("read positive fixture: %v", err)
	}
	return data
}

func TestFixtureTests(t *testing.T) {
	fixture := newRuntimeFixture(t, roleSecurity)

	t.Run("passes the positive fixture", func(t *testing.T) {
		response := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/detections/"+runtimeDetectionID+"/test", bearer(fixture.token(t, roleSecurity)),
			string(positiveFixtureBytes(t)))
		if response.Code != http.StatusOK {
			t.Fatalf("POST fixture test = %d: %s", response.Code, response.Body)
		}
		var body struct {
			Passed      bool             `json:"passed"`
			Differences []string         `json:"differences"`
			Proposals   []map[string]any `json:"proposals"`
		}
		decodeJSON(t, response, &body)
		if !body.Passed || len(body.Differences) != 0 || len(body.Proposals) != 1 {
			t.Errorf("fixture result = %+v, want passed with one proposal", body)
		}
		if len(body.Proposals) == 1 {
			assertJSONKeys(t, body.Proposals[0], []string{"details", "evidence", "severity", "subject", "summary"})
		}
	})

	t.Run("rejects a budget longer than the write timeout", func(t *testing.T) {
		dependencies := fixture.dependencies
		dependencies.WriteTimeout = 10 * time.Second
		router := api.NewRouter(dependencies)
		target := "/api/v1/detections/" + runtimeDetectionID + "/test"
		token := fixture.token(t, roleSecurity)
		// A malformed body proves the check runs before the body is read.
		for _, body := range []string{string(positiveFixtureBytes(t)), `{"window":`} {
			response := sendJSONWithHeaders(router, http.MethodPost, target, bearer(token), body)
			if response.Code != http.StatusConflict {
				t.Fatalf("POST fixture test with a long budget = %d, want 409: %s", response.Code, response.Body)
			}
			if !strings.Contains(response.Body.String(), "budget too long for a synchronous run; use simple-siem detect --fixture") {
				t.Errorf("body = %s, want the budget message", response.Body)
			}
		}
	})

	t.Run("redacts sensitive proposal fields", func(t *testing.T) {
		manifest := testFixtureManifest("redaction-fixture", "Redaction fixture")
		parsed, err := config.ParseDetectionManifest(manifest)
		if err != nil {
			t.Fatalf("ParseDetectionManifest: %v", err)
		}
		registration := detection.Registration{Manifest: manifest, Logic: redactionFixtureDetection{}}
		dependencies := fixture.dependencies
		dependencies.Registry = detection.Registry{
			Manifests:     map[string]config.DetectionManifest{parsed.ID: parsed},
			Registrations: map[string]detection.Registration{parsed.ID: registration},
			Inactive:      map[string]string{},
		}
		router := api.NewRouter(dependencies)
		body := `{"window":{"start":"2026-05-11T10:00:00Z","end":"2026-05-11T10:15:00Z"},"datasets":{},"expect":{"proposals":[]}}`
		response := sendJSONWithHeaders(router, http.MethodPost,
			"/api/v1/detections/"+parsed.ID+"/test", bearer(fixture.token(t, roleSecurity)), body)
		if response.Code != http.StatusOK {
			t.Fatalf("POST fixture test = %d: %s", response.Code, response.Body)
		}
		var result struct {
			Proposals []struct {
				Subject struct {
					Unmapped map[string]any `json:"unmapped"`
				} `json:"subject"`
				Details map[string]string `json:"details"`
			} `json:"proposals"`
		}
		decodeJSON(t, response, &result)
		if len(result.Proposals) != 1 {
			t.Fatalf("fixture proposals = %d, want 1", len(result.Proposals))
		}
		unmapped := result.Proposals[0].Subject.Unmapped
		for _, key := range []string{"api-key", "X-Private-Key", "headers.authorization"} {
			if value := unmapped[key]; value != "[REDACTED]" {
				t.Errorf("subject unmapped[%q] = %v, want [REDACTED]", key, value)
			}
		}
		if value := unmapped["host"]; value != "web01" {
			t.Errorf("subject unmapped.host = %v, want web01", value)
		}
		if value := result.Proposals[0].Details["api-key"]; value != "[REDACTED]" {
			t.Errorf("details[api-key] = %q, want [REDACTED]", value)
		}
	})

	t.Run("reports a failing expectation", func(t *testing.T) {
		var document map[string]any
		if err := json.Unmarshal(positiveFixtureBytes(t), &document); err != nil {
			t.Fatalf("decode positive fixture: %v", err)
		}
		document["expect"] = map[string]any{"proposals": []any{}}
		modified, err := json.Marshal(document)
		if err != nil {
			t.Fatalf("encode modified fixture: %v", err)
		}
		response := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/detections/"+runtimeDetectionID+"/test", bearer(fixture.token(t, roleSecurity)), string(modified))
		if response.Code != http.StatusOK {
			t.Fatalf("POST fixture test = %d: %s", response.Code, response.Body)
		}
		var body struct {
			Passed      bool     `json:"passed"`
			Differences []string `json:"differences"`
		}
		decodeJSON(t, response, &body)
		if body.Passed || len(body.Differences) == 0 {
			t.Errorf("fixture result = %+v, want a failing difference", body)
		}
	})

	t.Run("rejects invalid bodies", func(t *testing.T) {
		var document map[string]any
		if err := json.Unmarshal(positiveFixtureBytes(t), &document); err != nil {
			t.Fatalf("decode positive fixture: %v", err)
		}
		datasets := document["datasets"].(map[string]any)
		datasets["auth_event"] = datasets[runtimeDataset]
		delete(datasets, runtimeDataset)
		undeclared, err := json.Marshal(document)
		if err != nil {
			t.Fatalf("encode undeclared fixture: %v", err)
		}

		tests := []struct {
			name string
			body string
			want string
		}{
			{name: "malformed JSON", body: `{"window":`, want: ""},
			{name: "undeclared dataset", body: string(undeclared), want: "auth_event"},
			{name: "oversized body", body: strings.Repeat("x", (1<<20)+1), want: "request body too large"},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				response := sendJSONWithHeaders(fixture.router, http.MethodPost,
					"/api/v1/detections/"+runtimeDetectionID+"/test", bearer(fixture.token(t, roleSecurity)), test.body)
				if response.Code != http.StatusBadRequest {
					t.Fatalf("POST = %d, want 400: %s", response.Code, response.Body)
				}
				if test.want != "" && !strings.Contains(response.Body.String(), test.want) {
					t.Errorf("body = %s, want it to contain %q", response.Body, test.want)
				}
			})
		}
	})

	t.Run("shares the detection semaphore with manual runs", func(t *testing.T) {
		manifest := testFixtureManifest("blocking-fixture", "Blocking fixture")
		parsed, err := config.ParseDetectionManifest(manifest)
		if err != nil {
			t.Fatalf("ParseDetectionManifest: %v", err)
		}
		logic := &blockingFixtureDetection{entered: make(chan struct{}, 2), release: make(chan struct{})}
		registration := detection.Registration{Manifest: manifest, Logic: logic}
		dependencies := fixture.dependencies
		dependencies.Registry = detection.Registry{
			Manifests:     map[string]config.DetectionManifest{parsed.ID: parsed},
			Registrations: map[string]detection.Registration{parsed.ID: registration},
			Inactive:      map[string]string{},
		}
		router := api.NewRouter(dependencies)
		body := `{"window":{"start":"2026-05-11T10:00:00Z","end":"2026-05-11T10:15:00Z"},"datasets":{},"expect":{"proposals":[]}}`
		target := "/api/v1/detections/" + parsed.ID + "/test"
		token := fixture.token(t, roleSecurity)

		firstCodes := make(chan int, 2)
		for index := 0; index < 2; index++ {
			go func() {
				firstCodes <- sendJSONWithHeaders(router, http.MethodPost, target, bearer(token), body).Code
			}()
		}
		for index := 0; index < 2; index++ {
			select {
			case <-logic.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the fixture test did not reach the detection")
			}
		}

		runRequested := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.detection.run_requested")
		runs := countRows(t, fixture.db,
			"SELECT count(*) FROM detection_runs WHERE detection_id = ?", parsed.ID)

		second := sendJSONWithHeaders(router, http.MethodPost, target, bearer(token), body)
		if second.Code != http.StatusConflict {
			t.Errorf("third concurrent detection request = %d, want 409: %s", second.Code, second.Body)
		}
		manual := sendJSONWithHeaders(router, http.MethodPost,
			"/api/v1/detections/"+parsed.ID+"/runs", bearer(token),
			`{"window":{"start":"2026-05-11T10:00:00Z","end":"2026-05-11T10:15:00Z"}}`)
		if manual.Code != http.StatusConflict {
			t.Errorf("manual run while the semaphore is full = %d, want 409: %s", manual.Code, manual.Body)
		}
		if !strings.Contains(manual.Body.String(), "too many detection runs in progress") {
			t.Errorf("body = %s, want the capacity message", manual.Body)
		}
		if count := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.detection.run_requested"); count != runRequested {
			t.Errorf("run_requested events = %d, want the unchanged %d", count, runRequested)
		}
		if count := countRows(t, fixture.db,
			"SELECT count(*) FROM detection_runs WHERE detection_id = ?", parsed.ID); count != runs {
			t.Errorf("detection runs = %d, want the unchanged %d", count, runs)
		}

		close(logic.release)
		for index := 0; index < 2; index++ {
			if code := <-firstCodes; code != http.StatusOK {
				t.Errorf("in-flight fixture test = %d, want 200", code)
			}
		}
	})

	t.Run("sanitizes a panicking manual run", func(t *testing.T) {
		manifest := testFixtureManifest("panicking-run", "Panicking run")
		parsed, err := config.ParseDetectionManifest(manifest)
		if err != nil {
			t.Fatalf("ParseDetectionManifest: %v", err)
		}
		registration := detection.Registration{Manifest: manifest, Logic: panickingDetection{}}
		registry := detection.Registry{
			Manifests:     map[string]config.DetectionManifest{parsed.ID: parsed},
			Registrations: map[string]detection.Registration{parsed.ID: registration},
			Inactive:      map[string]string{},
		}
		router := api.NewRouter(detectionDependencies(fixture, registry))
		windowEnd := time.Date(2026, 5, 11, 10, 15, 0, 0, time.UTC)
		registerDetectionDataset(t, fixture, windowEnd)
		windowStart := windowEnd.Add(-15 * time.Minute)

		response := sendJSONWithHeaders(router, http.MethodPost,
			"/api/v1/detections/"+parsed.ID+"/runs", bearer(fixture.token(t, roleSecurity)),
			runBody(windowStart, windowEnd))
		if response.Code != http.StatusOK {
			t.Fatalf("POST panicking detection run = %d: %s", response.Code, response.Body)
		}
		var run detectionRunBody
		decodeJSON(t, response, &run)
		if run.Error == nil || *run.Error != "panic in detection logic" {
			t.Errorf("run error = %v, want the sanitized panic message", run.Error)
		}
		if strings.Contains(response.Body.String(), "goroutine") {
			t.Errorf("body = %s, want no stack frames", response.Body)
		}
		var stored string
		if err := fixture.db.Raw(
			"SELECT coalesce(error, '') FROM detection_runs WHERE detection_id = ?",
			parsed.ID).Scan(&stored).Error; err != nil {
			t.Fatalf("read the run row error: %v", err)
		}
		if !strings.Contains(stored, "panic: kaboom") {
			t.Errorf("stored run error = %q, want the full panic kept for operators", stored)
		}
	})

	t.Run("sanitizes a raw evaluation error", func(t *testing.T) {
		manifest := testFixtureManifest("failing-run", "Failing run")
		parsed, err := config.ParseDetectionManifest(manifest)
		if err != nil {
			t.Fatalf("ParseDetectionManifest: %v", err)
		}
		registration := detection.Registration{Manifest: manifest, Logic: failingDetection{}}
		registry := detection.Registry{
			Manifests:     map[string]config.DetectionManifest{parsed.ID: parsed},
			Registrations: map[string]detection.Registration{parsed.ID: registration},
			Inactive:      map[string]string{},
		}
		router := api.NewRouter(detectionDependencies(fixture, registry))
		windowEnd := time.Date(2026, 5, 11, 10, 15, 0, 0, time.UTC)
		registerDetectionDataset(t, fixture, windowEnd)

		response := sendJSONWithHeaders(router, http.MethodPost,
			"/api/v1/detections/"+parsed.ID+"/runs", bearer(fixture.token(t, roleSecurity)),
			runBody(windowEnd.Add(-15*time.Minute), windowEnd))
		if response.Code != http.StatusOK {
			t.Fatalf("POST failing detection run = %d: %s", response.Code, response.Body)
		}
		var run detectionRunBody
		decodeJSON(t, response, &run)
		if run.Error == nil || *run.Error != "detection evaluation failed" {
			t.Errorf("run error = %v, want the sanitized evaluation message", run.Error)
		}
		if strings.Contains(response.Body.String(), "internal detail") {
			t.Errorf("body = %s, want no raw evaluation error", response.Body)
		}
		var stored string
		if err := fixture.db.Raw(
			"SELECT coalesce(error, '') FROM detection_runs WHERE detection_id = ?",
			parsed.ID).Scan(&stored).Error; err != nil {
			t.Fatalf("read the run row error: %v", err)
		}
		if !strings.Contains(stored, "internal detail") {
			t.Errorf("stored run error = %q, want the raw error kept for operators", stored)
		}
	})

	t.Run("sanitizes a panicking fixture test", func(t *testing.T) {
		manifest := testFixtureManifest("panicking-fixture", "Panicking fixture")
		parsed, err := config.ParseDetectionManifest(manifest)
		if err != nil {
			t.Fatalf("ParseDetectionManifest: %v", err)
		}
		registration := detection.Registration{Manifest: manifest, Logic: panickingDetection{}}
		dependencies := fixture.dependencies
		dependencies.Registry = detection.Registry{
			Manifests:     map[string]config.DetectionManifest{parsed.ID: parsed},
			Registrations: map[string]detection.Registration{parsed.ID: registration},
			Inactive:      map[string]string{},
		}
		router := api.NewRouter(dependencies)
		body := `{"window":{"start":"2026-05-11T10:00:00Z","end":"2026-05-11T10:15:00Z"},"datasets":{},"expect":{"proposals":[]}}`

		response := sendJSONWithHeaders(router, http.MethodPost,
			"/api/v1/detections/"+parsed.ID+"/test", bearer(fixture.token(t, roleSecurity)), body)
		if response.Code != http.StatusOK {
			t.Fatalf("POST panicking fixture test = %d: %s", response.Code, response.Body)
		}
		var result struct {
			Differences []string `json:"differences"`
		}
		decodeJSON(t, response, &result)
		if len(result.Differences) != 1 ||
			!strings.Contains(result.Differences[0], "panic in detection logic") {
			t.Errorf("fixture differences = %v, want the sanitized panic message", result.Differences)
		}
		if strings.Contains(response.Body.String(), "goroutine") {
			t.Errorf("body = %s, want no stack frames", response.Body)
		}
	})
}

func TestDetectionBudgetErrorsExposeOnlyCanonicalMessage(t *testing.T) {
	const (
		canonicalBudgetError    = "detection budget exceeded"
		syntheticPrivateContext = "synthetic-private-context"
	)
	budgetErrors := []struct {
		id      string
		name    string
		message string
	}{
		{id: "budget-row", name: "valid row budget limit",
			message: "row budget exceeded: more than 1000 rows"},
		{id: "budget-row-context", name: "row budget limit with extra context",
			message: "row budget exceeded: more than 1000 rows; " + syntheticPrivateContext},
		{id: "budget-proposal", name: "valid proposal budget limit",
			message: "proposal count 11 exceeds budget 10"},
		{id: "budget-evidence-context", name: "evidence budget limit with extra context",
			message: "proposal 1: evidence count 11 exceeds budget 10: " + syntheticPrivateContext},
		{id: "budget-phrase", name: "diagnostic containing budget phrase",
			message: syntheticPrivateContext + " reported budget exceeded"},
	}

	t.Run("run history", func(t *testing.T) {
		fixture := newRuntimeFixture(t, roleReader)
		base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		ids := make(map[string]string, len(budgetErrors))
		for index, test := range budgetErrors {
			ids[test.id] = insertApiHistoryRun(t, fixture.db, runtimeDetectionID, "FAILED", "SHADOW",
				base.Add(time.Duration(index)*time.Minute), 1, test.message)
		}
		response := sendJSONWithHeaders(fixture.router, http.MethodGet,
			"/api/v1/detections/"+runtimeDetectionID+"/runs?pageSize=50",
			bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET detection history = %d: %s", response.Code, response.Body)
		}
		var page struct {
			Data []struct {
				ID    string  `json:"id"`
				Error *string `json:"error"`
			} `json:"data"`
		}
		decodeJSON(t, response, &page)
		errorsByID := make(map[string]*string, len(page.Data))
		for _, item := range page.Data {
			errorsByID[item.ID] = item.Error
		}
		for _, test := range budgetErrors {
			errorValue, found := errorsByID[ids[test.id]]
			if !found || errorValue == nil {
				t.Errorf("%s history error = %v (row found %v), want %q",
					test.name, errorValue, found, canonicalBudgetError)
				continue
			}
			if *errorValue != canonicalBudgetError {
				t.Errorf("%s history error = %q, want %q", test.name, *errorValue, canonicalBudgetError)
			}
		}
		if strings.Contains(response.Body.String(), syntheticPrivateContext) {
			t.Errorf("history body leaked synthetic private context: %s", response.Body)
		}
	})

	t.Run("manual run", func(t *testing.T) {
		fixture := newRuntimeFixture(t, roleSecurity)
		windowEnd := time.Date(2026, 5, 11, 10, 15, 0, 0, time.UTC)
		registerDetectionDataset(t, fixture, windowEnd)
		for _, test := range budgetErrors {
			manifest := testFixtureManifest(test.id, test.name)
			parsed, err := config.ParseDetectionManifest(manifest)
			if err != nil {
				t.Fatalf("ParseDetectionManifest(%s): %v", test.id, err)
			}
			registration := detection.Registration{
				Manifest: manifest,
				Logic:    failingMessageDetection{message: test.message},
			}
			registry := detection.Registry{
				Manifests:     map[string]config.DetectionManifest{parsed.ID: parsed},
				Registrations: map[string]detection.Registration{parsed.ID: registration},
				Inactive:      map[string]string{},
			}
			router := api.NewRouter(detectionDependencies(fixture, registry))
			response := sendJSONWithHeaders(router, http.MethodPost,
				"/api/v1/detections/"+parsed.ID+"/runs", bearer(fixture.token(t, roleSecurity)),
				runBody(windowEnd.Add(-15*time.Minute), windowEnd))
			if response.Code != http.StatusOK {
				t.Fatalf("%s manual run = %d: %s", test.name, response.Code, response.Body)
			}
			var run detectionRunBody
			decodeJSON(t, response, &run)
			if run.Status != string(detection.RunStatusFailed) {
				t.Errorf("%s manual run status = %q, want FAILED", test.name, run.Status)
			}
			if run.Error == nil {
				t.Errorf("%s manual run error = nil, want %q", test.name, canonicalBudgetError)
			} else if *run.Error != canonicalBudgetError {
				t.Errorf("%s manual run error = %q, want %q", test.name, *run.Error, canonicalBudgetError)
			}
			if strings.Contains(response.Body.String(), syntheticPrivateContext) {
				t.Errorf("%s manual response leaked synthetic private context: %s", test.name, response.Body)
			}
			var stored string
			if err := fixture.db.Raw(
				"SELECT coalesce(error, '') FROM detection_runs WHERE detection_id = ?",
				parsed.ID).Scan(&stored).Error; err != nil {
				t.Fatalf("read %s stored run error: %v", test.name, err)
			}
			if stored != test.message {
				t.Errorf("%s stored run error = %q, want full diagnostic %q", test.name, stored, test.message)
			}
		}
	})
}

type failingMessageDetection struct {
	message string
}

func (logic failingMessageDetection) Evaluate(context.Context, detection.Window) ([]detection.Proposal, error) {
	return nil, errors.New(logic.message)
}

type redactionFixtureDetection struct{}

func (redactionFixtureDetection) Evaluate(_ context.Context, window detection.Window) ([]detection.Proposal, error) {
	subject := ocsf.NewAuthentication(window.Start.Add(time.Minute), ocsf.ActivityLogon)
	auth, _ := subject.AsAuthentication()
	auth.User.Name = "alice"
	auth.DstEndpoint.Hostname = "web01"
	auth.StatusID = ocsf.StatusFailure
	auth.Unmapped = map[string]any{
		"api-key":               "plain",
		"X-Private-Key":         "private",
		"headers.authorization": "Bearer abc",
		"host":                  "web01",
	}
	return []detection.Proposal{{
		Subject:  subject,
		Summary:  "redaction fixture",
		Details:  map[string]string{"api-key": "plain", "host": "web01"},
		Evidence: []detection.Evidence{{EventTime: window.Start.Add(time.Minute)}},
	}}, nil
}

type blockingFixtureDetection struct {
	entered chan struct{}
	release chan struct{}
}

func (logic *blockingFixtureDetection) Evaluate(ctx context.Context, _ detection.Window) ([]detection.Proposal, error) {
	logic.entered <- struct{}{}
	select {
	case <-logic.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type panickingDetection struct{}

func (panickingDetection) Evaluate(context.Context, detection.Window) ([]detection.Proposal, error) {
	panic("kaboom")
}

type failingDetection struct{}

func (failingDetection) Evaluate(context.Context, detection.Window) ([]detection.Proposal, error) {
	return nil, errors.New("internal detail")
}

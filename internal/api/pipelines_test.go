package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/detections"
	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/api"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/fetcher"
	"github.com/RabbITCybErSeC/simple-siem/internal/pipeline"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	runtimePipelineID  = "auth-events"
	runtimeDataset     = "auth_events"
	runtimeDetectionID = "brute-force-then-success"

	roleReader   = "READ_ONLY"
	roleAnalyst  = "ANALYST"
	roleSecurity = "SECURITY_ENGINEER"
	roleService  = "SERVICE"
)

var (
	pipelineItemKeys     = []string{"consumers", "dataset", "fetchWatermark", "id", "lastRun", "schedule"}
	pipelineScheduleKeys = []string{"every", "ingestDelay"}
	pipelineRunKeys      = []string{"finishedAt", "id", "recordCount", "startedAt", "status", "trigger"}

	detectionItemKeys     = []string{"accessTags", "activeVersion", "alerting", "analystSteps", "consecutiveFailures", "description", "health", "id", "inactiveReason", "inputs", "lastRun", "name", "owner", "riskDescription", "running", "schedule", "severity", "status", "tags", "version", "windowWatermark"}
	detectionScheduleKeys = []string{"every", "window"}
	detectionInputKeys    = []string{"dataset", "watermark"}
	detectionRunKeys      = []string{"durationMs", "finishedAt", "id", "mode", "proposals", "startedAt", "status", "trigger"}
	detectionAlertingKeys = []string{"coalesceWindow", "maxAlertSpan", "mode"}
)

// runtimeRole is the local sign-in one route test needs.
type runtimeRole struct {
	email       string
	password    string
	displayName string
}

var runtimeRoles = map[string]runtimeRole{
	roleReader: {
		email:       "runtime-reader@example.com",
		password:    "runtime reader horse battery",
		displayName: "Runtime Reader",
	},
	roleAnalyst: {
		email:       "runtime-analyst@example.com",
		password:    "runtime analyst horse battery",
		displayName: "Runtime Analyst",
	},
	roleSecurity: {
		email:       "runtime-security@example.com",
		password:    "runtime security horse battery",
		displayName: "Runtime Security",
	},
	roleService: {
		email:       "runtime-service@example.com",
		password:    "runtime service horse battery",
		displayName: "Runtime Service",
	},
}

// runtimeFetcher blocks inside Fetch until release is closed, so a manual run
// can be caught in progress without sleeps.
type runtimeFetcher struct {
	entered chan fetcher.FetchRequest
	release chan struct{}
}

func newRuntimeFetcher() *runtimeFetcher {
	return &runtimeFetcher{entered: make(chan fetcher.FetchRequest, 4), release: make(chan struct{})}
}

func (fake *runtimeFetcher) Fetch(ctx context.Context, request fetcher.FetchRequest,
	_ func([]fetcher.SourceRecord) error) (fetcher.FetchStatus, error) {
	select {
	case fake.entered <- request:
	case <-ctx.Done():
		return canceledRuntimeFetch(ctx), ctx.Err()
	}
	select {
	case <-fake.release:
		return fetcher.FetchStatus{Status: fetcher.StatusOK}, nil
	case <-ctx.Done():
		return canceledRuntimeFetch(ctx), ctx.Err()
	}
}

func canceledRuntimeFetch(ctx context.Context) fetcher.FetchStatus {
	return fetcher.FetchStatus{
		Status: fetcher.StatusFailed,
		Errors: []fetcher.FetchError{{Code: fetcher.ErrorCodeCanceled, Message: ctx.Err().Error()}},
	}
}

// runtimeFixture is the router, database, and runtime collaborators one route
// test reads. Only the roles the test asked for have a token.
type runtimeFixture struct {
	router       *gin.Engine
	dependencies api.Dependencies
	db           *gorm.DB
	databaseURL  string
	fetcher      *runtimeFetcher
	tokens       map[string]string
}

func (fixture *runtimeFixture) token(t *testing.T, role string) string {
	t.Helper()
	token, exists := fixture.tokens[role]
	if !exists {
		t.Fatalf("the fixture has no %s user", role)
	}
	return token
}

func newRuntimeFixture(t *testing.T, roles ...string) *runtimeFixture {
	t.Helper()
	db, databaseURL := databasetest.NewUnmigrated(t)
	if _, err := database.Migrate(context.Background(), db); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}
	logger := slog.New(slog.DiscardHandler)
	service, err := auth.NewService(
		context.Background(),
		db,
		auth.Settings{IdleTimeout: 30 * time.Minute, AbsoluteLifetime: 12 * time.Hour},
		logger,
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	files := runtimeFiles(t)
	registry, err := detection.ValidateRegistrations(detections.All, files)
	if err != nil {
		t.Fatalf("ValidateRegistrations: %v", err)
	}
	store := dataset.NewPostgresStore(db)
	fake := newRuntimeFetcher()
	pipelineRunner := &pipeline.Runner{
		Files:    files,
		Database: db,
		Store:    store,
		NewFetcher: func(config.FetcherInstance) (fetcher.Fetcher, error) {
			return fake, nil
		},
		Logger: logger,
	}
	manualRuns := pipeline.NewManualRuns(pipelineRunner)
	dependencies := api.Dependencies{
		Logger:        logger,
		Auth:          service,
		AuditDatabase: db,
		Alerts:        &alerts.Reader{Database: db},
		Files:         files,
		Registry:      registry,
		Datasets:      store,
		ManualRuns:    manualRuns,
		Detections: &detection.Runner{
			Database: db,
			Store:    store,
			Registry: registry,
			Logger:   logger,
			Alerts:   &alerts.Service{},
		},
		WriteTimeout: 60 * time.Second,
		PublicURL:    authTestPublicURL,
	}

	router := api.NewRouter(dependencies)
	fixture := &runtimeFixture{
		router:       router,
		dependencies: dependencies,
		db:           db,
		databaseURL:  databaseURL,
		fetcher:      fake,
		tokens:       make(map[string]string, len(roles)),
	}
	admin, _ := apiAdmin(t, router, service)
	for _, role := range roles {
		definition := runtimeRoles[role]
		user := apiCreateUser(t, service, admin, definition.email, definition.displayName, role)
		apiActivateUser(t, service, admin, user.User.ID, definition.password)
		fixture.tokens[role] = loginTokenFor(t, router, definition.email, definition.password)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = fixture.dependencies.ManualRuns.Shutdown(ctx)
	})
	return fixture
}

// runtimeFiles is one Phase 1 pipeline that writes auth_events, plus two more
// file definitions for sorting and duration formatting.
func runtimeFiles(t *testing.T) config.Files {
	t.Helper()
	directory := t.TempDir()
	mapping := `id: auth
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
	mappingPath := filepath.Join(directory, "mappings", "auth.yaml")
	if err := os.MkdirAll(filepath.Dir(mappingPath), 0o755); err != nil {
		t.Fatalf("create mapping directory: %v", err)
	}
	if err := os.WriteFile(mappingPath, []byte(mapping), 0o600); err != nil {
		t.Fatalf("write mapping: %v", err)
	}

	retention := config.Duration(24 * time.Hour)
	lateness := config.Duration(10 * time.Minute)
	fetcherInstance := config.FetcherInstance{
		ID:   "elastic-dev",
		Type: "elasticsearch",
		Defaults: config.FetcherDefaults{
			TimeField:      "@timestamp",
			FetchTimeField: "event.ingested",
		},
	}
	schedule := func(every, ingestDelay time.Duration) config.Schedule {
		return config.Schedule{
			Every:       config.Duration(every),
			Timeout:     config.Duration(10 * time.Second),
			IngestDelay: config.Duration(ingestDelay),
			Overlap:     config.Duration(time.Minute),
			MaxCatchUp:  config.Duration(6 * time.Hour),
		}
	}
	pipelineFiles := func(id, datasetName string, every, ingestDelay time.Duration) config.Pipeline {
		stepID := id + "-step"
		return config.Pipeline{
			ID:       id,
			Version:  "0.1.0",
			Schedule: schedule(every, ingestDelay),
			Fetchers: []config.FetcherStep{{
				ID:  stepID,
				Ref: "elastic-dev",
				Inputs: map[string]config.Input{
					"index":          {Literal: "auth-*"},
					"query_template": {Literal: "auth-events"},
				},
			}},
			Processors: []config.Processor{{
				ID:       id + "-to-ocsf",
				Type:     "converter",
				From:     stepID + ".records",
				Mappings: []string{"mappings/auth.yaml"},
				Output:   "ocsf." + datasetName,
			}},
			Outputs: map[string]config.Output{
				datasetName: {
					From:            "ocsf." + datasetName,
					Retention:       &retention,
					AllowedLateness: &lateness,
				},
			},
		}
	}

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
		Fetchers: map[string]config.FetcherInstance{"elastic-dev": fetcherInstance},
		QueryTemplates: map[string]config.QueryTemplate{
			"auth-events": {
				ID:          "auth-events",
				FetcherType: "elasticsearch",
				Version:     "0.1.0",
				Parameters:  map[string]config.TemplateParameter{},
				RawQuery:    map[string]any{"query": map[string]any{"match_all": map[string]any{}}},
			},
		},
		Pipelines: []config.Pipeline{
			pipelineFiles(runtimePipelineID, runtimeDataset, 5*time.Minute, time.Minute),
			pipelineFiles("dns-events", "dns_events", 2*time.Hour, 2*time.Hour),
			pipelineFiles("edr-events", "edr_events", 0, 30*time.Second),
		},
	}
}

func registerRuntimeDataset(t *testing.T, fixture *runtimeFixture, fetchWatermark, datasetWatermark time.Time) {
	t.Helper()
	ctx := context.Background()
	err := fixture.db.Transaction(func(transaction *gorm.DB) error {
		return fixture.dependencies.Datasets.RegisterDataset(ctx, transaction, dataset.Dataset{
			Name:            runtimeDataset,
			PipelineID:      runtimePipelineID,
			Retention:       24 * time.Hour,
			AllowedLateness: 10 * time.Minute,
		})
	})
	if err != nil {
		t.Fatalf("register dataset: %v", err)
	}
	if err := fixture.db.Exec(
		"UPDATE datasets SET fetch_watermark = ?, dataset_watermark = ? WHERE name = ?",
		fetchWatermark, datasetWatermark, runtimeDataset,
	).Error; err != nil {
		t.Fatalf("set watermarks: %v", err)
	}
}

func insertRuntimePipelineRun(t *testing.T, fixture *runtimeFixture, startedAt time.Time) string {
	t.Helper()
	var runID string
	err := fixture.db.Raw(`
		INSERT INTO pipeline_runs (pipeline_id, dataset, status, trigger, records_written, started_at, finished_at)
		VALUES (?, ?, 'OK', 'SCHEDULED', 12, ?, ?)
		RETURNING id::text`, runtimePipelineID, runtimeDataset, startedAt, startedAt.Add(time.Minute)).Scan(&runID).Error
	if err != nil {
		t.Fatalf("insert pipeline run: %v", err)
	}
	return runID
}

// runBody is the window body both run routes accept.
func runBody(start, end time.Time) string {
	return fmt.Sprintf(`{"window":{"start":%q,"end":%q}}`,
		start.Format(time.RFC3339), end.Format(time.RFC3339))
}

// countRows runs one count query and returns its result.
func countRows(t *testing.T, db *gorm.DB, query string, args ...any) int64 {
	t.Helper()
	var count int64
	if err := db.Raw(query, args...).Scan(&count).Error; err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return count
}

func TestPipelineReads(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader)

	t.Run("without files", func(t *testing.T) {
		dependencies := fixture.dependencies
		dependencies.Files = config.Files{}
		router := api.NewRouter(dependencies)
		response := sendJSONWithHeaders(router, http.MethodGet, "/api/v1/pipelines",
			bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET /pipelines without files = %d: %s", response.Code, response.Body)
		}
		var body struct {
			Data []map[string]any `json:"data"`
		}
		decodeJSON(t, response, &body)
		if body.Data == nil || len(body.Data) != 0 {
			t.Errorf("GET /pipelines without files data = %v, want an empty array", body.Data)
		}
	})

	t.Run("lists pipelines with their runtime state", func(t *testing.T) {
		base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		fetchWatermark := base
		datasetWatermark := base.Add(-10 * time.Minute)
		registerRuntimeDataset(t, fixture, fetchWatermark, datasetWatermark)
		runID := insertRuntimePipelineRun(t, fixture, base.Add(-30*time.Minute))

		response := sendJSONWithHeaders(fixture.router, http.MethodGet, "/api/v1/pipelines",
			bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET /pipelines = %d: %s", response.Code, response.Body)
		}
		var list struct {
			Data []map[string]any `json:"data"`
		}
		decodeJSON(t, response, &list)
		if len(list.Data) != 3 {
			t.Fatalf("GET /pipelines data = %d items, want 3", len(list.Data))
		}
		if got := []any{list.Data[0]["id"], list.Data[1]["id"], list.Data[2]["id"]}; !slices.Equal(got, []any{"auth-events", "dns-events", "edr-events"}) {
			t.Errorf("pipeline ids = %v, want sorted", got)
		}
		assertJSONKeys(t, list.Data[0], pipelineItemKeys)
		schedule, ok := list.Data[0]["schedule"].(map[string]any)
		if !ok {
			t.Fatalf("auth-events schedule = %v, want an object", list.Data[0]["schedule"])
		}
		assertJSONKeys(t, schedule, pipelineScheduleKeys)

		authItem := list.Data[0]
		if authItem["dataset"] != runtimeDataset {
			t.Errorf("auth-events dataset = %v, want %q", authItem["dataset"], runtimeDataset)
		}
		if got := authItem["fetchWatermark"]; got != fetchWatermark.Format(time.RFC3339) {
			t.Errorf("auth-events fetchWatermark = %v, want %s", got, fetchWatermark.Format(time.RFC3339))
		}
		if schedule["every"] != "5m" || schedule["ingestDelay"] != "1m" {
			t.Errorf("auth-events schedule = %v, want 5m/1m", schedule)
		}
		consumers, ok := authItem["consumers"].([]any)
		if !ok || len(consumers) != 1 || consumers[0] != runtimeDetectionID {
			t.Errorf("auth-events consumers = %v, want [%q]", authItem["consumers"], runtimeDetectionID)
		}
		lastRun, ok := authItem["lastRun"].(map[string]any)
		if !ok {
			t.Fatalf("auth-events lastRun = %v, want an object", authItem["lastRun"])
		}
		assertJSONKeys(t, lastRun, pipelineRunKeys)
		if lastRun["id"] != runID || lastRun["recordCount"] != float64(12) ||
			lastRun["status"] != "OK" || lastRun["trigger"] != "SCHEDULED" {
			t.Errorf("auth-events lastRun = %v, want the inserted run", lastRun)
		}

		edrSchedule := list.Data[2]["schedule"].(map[string]any)
		if edrSchedule["every"] != nil || edrSchedule["ingestDelay"] != "30s" {
			t.Errorf("edr-events schedule = %v, want null/30s", edrSchedule)
		}
		if list.Data[2]["fetchWatermark"] != nil || list.Data[2]["lastRun"] != nil {
			t.Errorf("edr-events watermark/lastRun = %v/%v, want null/null",
				list.Data[2]["fetchWatermark"], list.Data[2]["lastRun"])
		}
		if dnsSchedule := list.Data[1]["schedule"].(map[string]any); dnsSchedule["every"] != "2h" || dnsSchedule["ingestDelay"] != "2h" {
			t.Errorf("dns-events schedule = %v, want 2h/2h", dnsSchedule)
		}

		detail := sendJSONWithHeaders(fixture.router, http.MethodGet, "/api/v1/pipelines/"+runtimePipelineID,
			bearer(fixture.token(t, roleReader)), "")
		if detail.Code != http.StatusOK {
			t.Fatalf("GET /pipelines/auth-events = %d: %s", detail.Code, detail.Body)
		}
		var item map[string]any
		decodeJSON(t, detail, &item)
		assertJSONKeys(t, item, pipelineItemKeys)

		unknown := sendJSONWithHeaders(fixture.router, http.MethodGet, "/api/v1/pipelines/missing",
			bearer(fixture.token(t, roleReader)), "")
		if unknown.Code != http.StatusNotFound {
			t.Errorf("GET /pipelines/missing = %d, want 404", unknown.Code)
		}
		extra := sendJSONWithHeaders(fixture.router, http.MethodGet, "/api/v1/pipelines?limit=1",
			bearer(fixture.token(t, roleReader)), "")
		if extra.Code != http.StatusBadRequest {
			t.Errorf("GET /pipelines?limit=1 = %d, want 400", extra.Code)
		}
	})
}

func validRuntimeWindow() (time.Time, time.Time) {
	now := time.Now().UTC().Truncate(time.Second)
	return now.Add(-2 * time.Hour), now.Add(-time.Hour)
}

func pipelineRunAuditRunID(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var runID string
	if err := db.Raw(`
		SELECT changes->>'runId' FROM audit_events
		WHERE event_name = 'simple_siem.pipeline.run_requested'
		ORDER BY created_at DESC LIMIT 1`).Scan(&runID).Error; err != nil {
		t.Fatalf("read the pipeline run audit event: %v", err)
	}
	return runID
}

func waitForPipelineRun(t *testing.T, db *gorm.DB, runID string) string {
	t.Helper()
	var status string
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := db.Raw("SELECT status FROM pipeline_runs WHERE id = ?", runID).Scan(&status).Error
		if err == nil && status != "" && status != "RUNNING" {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("pipeline run %s did not finish (status %q)", runID, status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPipelineRuns(t *testing.T) {
	fixture := newRuntimeFixture(t, roleSecurity, roleAnalyst)
	start, end := validRuntimeWindow()
	valid := runBody(start, end)

	t.Run("rejects invalid windows and bodies", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		tests := []struct {
			name string
			body string
		}{
			{name: "missing window", body: `{}`},
			{name: "variables", body: `{"window":{"start":"` + start.Format(time.RFC3339) + `","end":"` + end.Format(time.RFC3339) + `"},"variables":{"user":"alice"}}`},
			{name: "null variables", body: `{"window":{"start":"` + start.Format(time.RFC3339) + `","end":"` + end.Format(time.RFC3339) + `"},"variables":null}`},
			{name: "advance watermark", body: `{"window":{"start":"` + start.Format(time.RFC3339) + `","end":"` + end.Format(time.RFC3339) + `"},"advanceWatermark":true}`},
			{name: "unknown field", body: valid[:len(valid)-1] + `,"unknown":true}`},
			{name: "start not before end", body: runBody(start, start)},
			{name: "fractional second", body: fmt.Sprintf(`{"window":{"start":%q,"end":%q}}`,
				start.Add(500*time.Millisecond).Format(time.RFC3339Nano), end.Format(time.RFC3339))},
			{name: "non-UTC offset", body: runBody(start.In(time.FixedZone("CET", 3600)), end)},
			{name: "end in the future", body: runBody(now.Add(-time.Hour), now.Add(time.Hour))},
			{name: "longer than max catch up", body: runBody(now.Add(-8*time.Hour), now.Add(-time.Hour))},
			{name: "start before retention", body: runBody(now.Add(-25*time.Hour), now.Add(-24*time.Hour-time.Minute))},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				response := sendJSONWithHeaders(fixture.router, http.MethodPost,
					"/api/v1/pipelines/"+runtimePipelineID+"/runs", bearer(fixture.token(t, roleSecurity)), test.body)
				if response.Code != http.StatusBadRequest {
					t.Errorf("POST = %d, want 400: %s", response.Code, response.Body)
				}
			})
		}
		if count := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.pipeline.run_requested"); count != 0 {
			t.Errorf("audit events after rejected windows = %d, want 0", count)
		}

		unknown := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/pipelines/missing/runs", bearer(fixture.token(t, roleSecurity)), valid)
		if unknown.Code != http.StatusNotFound {
			t.Errorf("POST unknown pipeline = %d, want 404: %s", unknown.Code, unknown.Body)
		}
		analyst := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/pipelines/"+runtimePipelineID+"/runs", bearer(fixture.token(t, roleAnalyst)), valid)
		if analyst.Code != http.StatusForbidden {
			t.Errorf("POST as ANALYST = %d, want 403: %s", analyst.Code, analyst.Body)
		}
	})

	t.Run("fails when the audit write fails", func(t *testing.T) {
		broken, err := database.Open(context.Background(), config.Config{DatabaseURL: fixture.databaseURL})
		if err != nil {
			t.Fatalf("open a second database handle: %v", err)
		}
		brokenPool, err := broken.DB()
		if err != nil {
			t.Fatalf("get the second connection pool: %v", err)
		}
		_ = brokenPool.Close()
		dependencies := fixture.dependencies
		dependencies.AuditDatabase = broken
		router := api.NewRouter(dependencies)
		response := sendJSONWithHeaders(router, http.MethodPost,
			"/api/v1/pipelines/"+runtimePipelineID+"/runs", bearer(fixture.token(t, roleSecurity)),
			runBody(start, end))
		if response.Code != http.StatusInternalServerError {
			t.Fatalf("POST with a failing audit = %d, want 500: %s", response.Code, response.Body)
		}
		if count := countRows(t, fixture.db, "SELECT count(*) FROM pipeline_runs"); count != 0 {
			t.Errorf("pipeline runs after the audit failure = %d, want 0", count)
		}
	})

	t.Run("accepts a manual run", func(t *testing.T) {
		response := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/pipelines/"+runtimePipelineID+"/runs", bearer(fixture.token(t, roleSecurity)), valid)
		if response.Code != http.StatusAccepted {
			t.Fatalf("POST /pipelines/%s/runs = %d: %s", runtimePipelineID, response.Code, response.Body)
		}
		var accepted struct {
			RunID      string `json:"runId"`
			PipelineID string `json:"pipelineId"`
			Window     struct {
				Start string `json:"start"`
				End   string `json:"end"`
			} `json:"window"`
		}
		decodeJSON(t, response, &accepted)
		if accepted.RunID == "" || accepted.PipelineID != runtimePipelineID {
			t.Fatalf("accepted run = %+v, want the id and pipeline", accepted)
		}
		if accepted.Window.Start != start.Format(time.RFC3339) || accepted.Window.End != end.Format(time.RFC3339) {
			t.Errorf("accepted window = %+v, want the posted window", accepted.Window)
		}

		request := <-fixture.fetcher.entered
		if !request.Window.Start.Equal(start) || !request.Window.End.Equal(end) {
			t.Errorf("fetch window = [%s, %s), want [%s, %s)",
				request.Window.Start, request.Window.End, start, end)
		}
		if count := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.pipeline.run_requested"); count != 1 {
			t.Errorf("pipeline run audit events = %d, want 1", count)
		}
		if auditedID := pipelineRunAuditRunID(t, fixture.db); auditedID != accepted.RunID {
			t.Errorf("audit run id = %q, want %q", auditedID, accepted.RunID)
		}

		second := sendJSONWithHeaders(fixture.router, http.MethodPost,
			"/api/v1/pipelines/"+runtimePipelineID+"/runs", bearer(fixture.token(t, roleSecurity)), valid)
		if second.Code != http.StatusConflict {
			t.Errorf("second POST = %d, want 409: %s", second.Code, second.Body)
		}
		if count := countRows(t, fixture.db,
			"SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.pipeline.run_requested"); count != 1 {
			t.Errorf("audit events after the rejected run = %d, want 1", count)
		}

		close(fixture.fetcher.release)
		if status := waitForPipelineRun(t, fixture.db, accepted.RunID); status != "OK" {
			t.Errorf("run status = %q, want OK", status)
		}
	})

	t.Run("keeps running after the client disconnects", func(t *testing.T) {
		server := httptest.NewServer(fixture.router)
		defer server.Close()

		request, err := http.NewRequest(http.MethodPost,
			server.URL+"/api/v1/pipelines/"+runtimePipelineID+"/runs",
			strings.NewReader(runBody(start, end)))
		if err != nil {
			t.Fatalf("build the request: %v", err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+fixture.token(t, roleSecurity))
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatalf("POST the run: %v", err)
		}
		var accepted struct {
			RunID string `json:"runId"`
		}
		if err := json.NewDecoder(response.Body).Decode(&accepted); err != nil {
			t.Fatalf("decode the accepted run: %v", err)
		}
		_ = response.Body.Close()
		server.Client().CloseIdleConnections()
		<-fixture.fetcher.entered

		// The fetcher release is already closed by the accepted-run subtest, so
		// this run finishes without a second release.
		if status := waitForPipelineRun(t, fixture.db, accepted.RunID); status != "OK" {
			t.Errorf("run status after the client disconnected = %q, want OK", status)
		}
	})
}

func TestRuntimeReadPermissions(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader)
	for _, target := range []string{"/api/v1/pipelines", "/api/v1/detections"} {
		response := sendJSONWithHeaders(fixture.router, http.MethodGet, target,
			bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Errorf("GET %s with READ_ONLY = %d, want 200: %s", target, response.Code, response.Body)
		}
		assertNoStore(t, response)
	}
	for _, target := range []string{
		"/api/v1/pipelines/" + runtimePipelineID + "/runs",
		"/api/v1/detections/" + runtimeDetectionID + "/runs",
		"/api/v1/detections/" + runtimeDetectionID + "/test",
	} {
		response := sendJSONWithHeaders(fixture.router, http.MethodPost, target,
			bearer(fixture.token(t, roleReader)), "{}")
		if response.Code != http.StatusForbidden {
			t.Errorf("POST %s with READ_ONLY = %d, want 403: %s", target, response.Code, response.Body)
		}
	}
}

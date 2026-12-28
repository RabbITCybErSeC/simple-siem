package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/api"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	alertListPath = "/api/v1/alerts"

	alertAnalystEmail     = "alert-analyst@example.com"
	alertAnalystPassword  = "alert analyst horse battery"
	alertReaderEmail      = "alert-reader@example.com"
	alertReaderPassword   = "alert reader horse battery"
	alertRolelessEmail    = "alert-roleless@example.com"
	alertRolelessPassword = "alert roleless horse battery"

	absentAlertID      = "00000000-0000-4000-8000-000000000000"
	alertTestSessionID = "00000000-0000-4000-8000-000000000002"
)

var (
	alertSummaryKeys = []string{
		"case", "closureReason", "detectionId", "detectionVersion", "evidenceCount",
		"firstEventAt", "id", "lastEventAt", "occurrenceCount", "outcome", "severity",
		"status", "title",
	}
	alertDetailKeys = []string{
		"alertIdentityHash", "case", "closureReason", "coalescing", "createdAt",
		"details", "detectionId", "detectionVersion", "evidenceCount", "firstEventAt",
		"id", "identity", "identitySchemaVersion", "lastDetectionRunId", "lastEventAt",
		"linkedAlertIds", "occurrenceCount", "outcome", "severity", "status",
		"subject", "title", "updatedAt",
	}
	alertOccurrenceKeys = []string{
		"detectionRunId", "firstEventAt", "id", "lastEventAt", "newEvidenceCount", "observedAt",
	}
	alertEvidenceKeys = []string{
		"dataset", "eventTime", "fetcherInstanceId", "id", "observedAt", "ocsf", "sourceId",
		"sourceIndex",
	}
	// alertSecretAdditions are the sensitive key shapes redaction must catch.
	alertSecretAdditions = map[string]string{
		"api-key":               "plain",
		"private-key":           "private",
		"X-Api-Key":             "mixed",
		"headers.authorization": "path",
	}
)

// alertListBody is one cursor list response as a test reads it.
type alertListBody struct {
	Data       []map[string]any `json:"data"`
	Pagination struct {
		Limit      int     `json:"limit"`
		NextCursor *string `json:"nextCursor"`
	} `json:"pagination"`
}

// alertSeed describes one alerts row an API test inserts.
type alertSeed struct {
	DetectionID     string
	Title           string
	Severity        string
	LastEventAt     time.Time
	Subject         string
	Details         string
	EvidenceCount   int
	OccurrenceCount int
	PreviousAlertID *string
}

// alertFixture is the router, users, and alerts one alert route test reads.
type alertFixture struct {
	router       *gin.Engine
	database     *gorm.DB
	service      *auth.Service
	admin        auth.Actor
	analystToken string
	readerToken  string
	alphaID      string
	deltaID      string
	firstRunID   string
	secondRunID  string
	caseNumber   int64
}

func newAlertFixture(t *testing.T) *alertFixture {
	t.Helper()
	database := databasetest.New(t)
	logger := slog.New(slog.DiscardHandler)
	service, err := auth.NewService(
		context.Background(),
		database,
		auth.Settings{IdleTimeout: 30 * time.Minute, AbsoluteLifetime: 12 * time.Hour},
		logger,
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	router := api.NewRouter(api.Dependencies{
		Logger:        logger,
		Auth:          service,
		AuditDatabase: database,
		Alerts:        &alerts.Reader{Database: database},
		PublicURL:     authTestPublicURL,
	})

	admin := createTestAdmin(t, service)
	adminActor := auth.Actor{
		UserID:      admin.ID,
		SessionID:   alertTestSessionID,
		Email:       admin.Email,
		DisplayName: admin.DisplayName,
		Roles:       []string{auth.RoleAdmin},
	}
	analyst := apiCreateUser(t, service, adminActor, alertAnalystEmail, "Alert Analyst", "ANALYST")
	apiActivateUser(t, service, adminActor, analyst.User.ID, alertAnalystPassword)
	reader := apiCreateUser(t, service, adminActor, alertReaderEmail, "Alert Reader", "READ_ONLY")
	apiActivateUser(t, service, adminActor, reader.User.ID, alertReaderPassword)

	caseID, caseNumber := insertCaseRow(t, database, caseSeed{Title: "Alert case"})
	base := time.Now().UTC().Truncate(time.Second)
	additional := map[string]any{"host": "web01"}
	for key, value := range alertSecretAdditions {
		additional[key] = value
	}
	subject, err := json.Marshal(apiAuthEvent(base.Add(-3*time.Hour), additional))
	if err != nil {
		t.Fatalf("encode the alert subject: %v", err)
	}
	alphaID := insertAlertRow(t, database, alertSeed{
		DetectionID:     "brute-force",
		Title:           "Alpha alert",
		Severity:        "HIGH",
		LastEventAt:     base.Add(-3 * time.Hour),
		Subject:         string(subject),
		Details:         `{"apiKey":"secret","host":"h"}`,
		EvidenceCount:   2,
		OccurrenceCount: 2,
	})
	if err := database.Exec(
		"INSERT INTO case_alerts (case_id, alert_id, outcome, closure_reason) VALUES (?, ?, 'MALICIOUS', 'CONFIRMED_THREAT')",
		caseID, alphaID,
	).Error; err != nil {
		t.Fatalf("link the alert to its case: %v", err)
	}
	insertAlertRow(t, database, alertSeed{
		DetectionID: "brute-force",
		Title:       "Beta alert",
		Severity:    "HIGH",
		LastEventAt: base.Add(-2 * time.Hour),
	})
	insertAlertRow(t, database, alertSeed{
		DetectionID: "other-detection",
		Title:       "Gamma alert",
		Severity:    "LOW",
		LastEventAt: base.Add(-time.Hour),
	})
	deltaID := insertAlertRow(t, database, alertSeed{
		DetectionID:     "brute-force",
		Title:           "Delta alert",
		Severity:        "HIGH",
		LastEventAt:     base.Add(-30 * time.Minute),
		PreviousAlertID: &alphaID,
	})

	firstRunID := insertDetectionRun(t, database, base.Add(-5*time.Hour))
	secondRunID := insertDetectionRun(t, database, base.Add(-4*time.Hour))
	insertOccurrence(t, database, alphaID, firstRunID,
		base.Add(-3*time.Hour-50*time.Minute), base.Add(-3*time.Hour-40*time.Minute), base.Add(-2*time.Hour))
	insertOccurrence(t, database, alphaID, secondRunID,
		base.Add(-3*time.Hour-30*time.Minute), base.Add(-3*time.Hour-20*time.Minute), base.Add(-time.Hour))

	store := dataset.NewPostgresStore(database)
	if err := database.Transaction(func(transaction *gorm.DB) error {
		return store.RegisterDataset(context.Background(), transaction, dataset.Dataset{
			Name:            "auth_events",
			PipelineID:      "pipeline-auth-events",
			Retention:       72 * time.Hour,
			AllowedLateness: 0,
		})
	}); err != nil {
		t.Fatalf("register the auth_events dataset: %v", err)
	}
	cachedKey := dataset.SourceKey{FetcherInstanceID: "fixture", Index: "auth", DocumentID: "doc-1"}
	cachedTime := base.Add(-3*time.Hour - 30*time.Minute)
	cachedEvent := apiAuthEvent(cachedTime, additional)
	if err := database.Transaction(func(transaction *gorm.DB) error {
		return store.WriteBatch(context.Background(), transaction, "auth_events", dataset.Batch{
			RunID:   "alert-test-run",
			Records: []dataset.Record{{Key: cachedKey, EventTime: cachedTime, Event: cachedEvent}},
		})
	}); err != nil {
		t.Fatalf("cache the evidence event: %v", err)
	}
	insertEvidence(t, database, alphaID, cachedKey.Hash(), cachedTime, "doc-1")
	goneHash := sha256.Sum256([]byte("doc-2"))
	insertEvidence(t, database, alphaID, goneHash[:], base.Add(-3*time.Hour-10*time.Minute), "doc-2")

	return &alertFixture{
		router:       router,
		database:     database,
		service:      service,
		admin:        adminActor,
		analystToken: loginTokenFor(t, router, alertAnalystEmail, alertAnalystPassword),
		readerToken:  loginTokenFor(t, router, alertReaderEmail, alertReaderPassword),
		alphaID:      alphaID,
		deltaID:      deltaID,
		firstRunID:   firstRunID,
		secondRunID:  secondRunID,
		caseNumber:   caseNumber,
	}
}

func insertAlertRow(t *testing.T, database *gorm.DB, seed alertSeed) string {
	t.Helper()
	if seed.Subject == "" {
		seed.Subject = `{"time":1778493660000,"class_uid":3002,"category_uid":3,"activity_id":1,"type_uid":300201,"severity_id":1,"metadata":{"version":"1.9.0","product":{"vendor_name":"test","name":"test"}},"user":{"name":"alice"},"dst_endpoint":{"hostname":"web01"}}`
	}
	if seed.Details == "" {
		seed.Details = "{}"
	}
	if seed.EvidenceCount == 0 {
		seed.EvidenceCount = 1
	}
	if seed.OccurrenceCount == 0 {
		seed.OccurrenceCount = 1
	}
	var alertID string
	err := database.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, details, severity, status,
		                    first_event_at, last_event_at, evidence_count, occurrence_count,
		                    previous_alert_id)
		VALUES (?, '1.0.0', gen_random_uuid()::text, 1, '{}'::jsonb, ?::jsonb, ?, ?::jsonb,
		        ?, 'OPEN', ?, ?, ?, ?, ?)
		RETURNING id::text AS id`,
		seed.DetectionID, seed.Subject, seed.Title, seed.Details, seed.Severity,
		seed.LastEventAt.Add(-time.Hour), seed.LastEventAt, seed.EvidenceCount,
		seed.OccurrenceCount, seed.PreviousAlertID).Scan(&alertID).Error
	if err != nil {
		t.Fatalf("insert alert %q: %v", seed.Title, err)
	}
	return alertID
}

func insertDetectionRun(t *testing.T, database *gorm.DB, windowStart time.Time) string {
	t.Helper()
	var runID string
	err := database.Raw(`
		INSERT INTO detection_runs (detection_id, detection_version, status,
		                            window_start, window_end, revision, started_at)
		VALUES ('brute-force', '1.0.0', 'OK', ?, ?, 1, ?)
		RETURNING id::text AS id`,
		windowStart, windowStart.Add(15*time.Minute), windowStart).Scan(&runID).Error
	if err != nil {
		t.Fatalf("insert detection run: %v", err)
	}
	return runID
}

func insertOccurrence(t *testing.T, database *gorm.DB, alertID, runID string,
	firstEventAt, lastEventAt, observedAt time.Time) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO alert_occurrences (alert_id, detection_run_id, new_evidence_count,
		                               first_event_at, last_event_at, observed_at)
		VALUES (?, ?, 1, ?, ?, ?)`,
		alertID, runID, firstEventAt, lastEventAt, observedAt).Error
	if err != nil {
		t.Fatalf("insert alert occurrence: %v", err)
	}
}

func insertEvidence(t *testing.T, database *gorm.DB, alertID string, sourceKeyHash []byte,
	eventTime time.Time, documentID string) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO alert_evidence (alert_id, source_key_hash, fetcher_instance_id,
		                            source_index, document_id, event_time)
		VALUES (?, ?, 'fixture', 'auth', ?, ?)`,
		alertID, sourceKeyHash, documentID, eventTime).Error
	if err != nil {
		t.Fatalf("insert alert evidence %q: %v", documentID, err)
	}
}

func decodeAlertList(t *testing.T, response *httptest.ResponseRecorder) alertListBody {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("alert list = %d, want 200: %s", response.Code, response.Body)
	}
	var body alertListBody
	decodeJSON(t, response, &body)
	return body
}

func alertItemByTitle(t *testing.T, items []map[string]any, title string) map[string]any {
	t.Helper()
	for _, item := range items {
		if item["title"] == title {
			return item
		}
	}
	t.Fatalf("no alert titled %q in %v", title, items)
	return nil
}

func alertTitles(items []map[string]any) []string {
	titles := make([]string, len(items))
	for index, item := range items {
		titles[index] = item["title"].(string)
	}
	return titles
}

func TestAlertRoutesRead(t *testing.T) {
	fixture := newAlertFixture(t)
	routes := []string{
		alertListPath,
		alertListPath + "/" + fixture.alphaID,
		alertListPath + "/" + fixture.alphaID + "/occurrences",
		alertListPath + "/" + fixture.alphaID + "/evidence",
	}

	t.Run("analyst and read only can read every route", func(t *testing.T) {
		for _, token := range []string{fixture.analystToken, fixture.readerToken} {
			for _, route := range routes {
				response := get(fixture.router, route, "", bearer(token))
				if response.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200: %s", route, response.Code, response.Body)
				}
				assertNoStore(t, response)
			}
		}
	})

	t.Run("roleless user is denied and audited", func(t *testing.T) {
		roleless := apiCreateUser(t, fixture.service, fixture.admin, alertRolelessEmail, "Alert Roleless")
		apiActivateUser(t, fixture.service, fixture.admin, roleless.User.ID, alertRolelessPassword)
		token := loginTokenFor(t, fixture.router, alertRolelessEmail, alertRolelessPassword)

		for _, route := range routes {
			response := get(fixture.router, route, "", bearer(token))
			if response.Code != http.StatusForbidden {
				t.Fatalf("GET %s = %d, want 403: %s", route, response.Code, response.Body)
			}
			assertErrorCode(t, response, "FORBIDDEN", "permission denied")
			assertNoStore(t, response)
		}

		var denied int64
		err := fixture.database.Raw(`
			SELECT count(*) FROM audit_events
			WHERE event_name = 'simple_siem.auth.permission_denied'
			  AND event_outcome = 'DENIED'
			  AND target_type = 'ROUTE'
			  AND target_id = ?
			  AND actor_id = ?`,
			alertListPath, roleless.User.ID,
		).Scan(&denied).Error
		if err != nil {
			t.Fatalf("read the permission denial: %v", err)
		}
		if denied != 1 {
			t.Fatalf("permission denials for %s = %d, want 1", alertListPath, denied)
		}
	})

	t.Run("list pages newest first", func(t *testing.T) {
		first := decodeAlertList(t, get(fixture.router, alertListPath+"?limit=2", "", bearer(fixture.analystToken)))
		if got := alertTitles(first.Data); !slices.Equal(got, []string{"Delta alert", "Gamma alert"}) {
			t.Fatalf("first page titles = %v, want [Delta alert Gamma alert]", got)
		}
		if first.Pagination.Limit != 2 {
			t.Errorf("pagination limit = %d, want 2", first.Pagination.Limit)
		}
		if first.Pagination.NextCursor == nil {
			t.Fatal("first page nextCursor = null, want a cursor")
		}

		second := decodeAlertList(t, get(fixture.router,
			alertListPath+"?limit=2&cursor="+url.QueryEscape(*first.Pagination.NextCursor),
			"", bearer(fixture.analystToken)))
		if got := alertTitles(second.Data); !slices.Equal(got, []string{"Beta alert", "Alpha alert"}) {
			t.Fatalf("second page titles = %v, want [Beta alert Alpha alert]", got)
		}
		if second.Pagination.NextCursor != nil {
			t.Errorf("second page nextCursor = %q, want null", *second.Pagination.NextCursor)
		}
	})

	t.Run("list filters with csv parameters", func(t *testing.T) {
		body := decodeAlertList(t, get(fixture.router,
			alertListPath+"?detection=brute-force&severity=HIGH", "", bearer(fixture.analystToken)))
		if got := alertTitles(body.Data); !slices.Equal(got, []string{"Delta alert", "Beta alert", "Alpha alert"}) {
			t.Fatalf("filtered titles = %v, want the three brute-force HIGH alerts", got)
		}
	})

	t.Run("relative range keeps paging", func(t *testing.T) {
		first := decodeAlertList(t, get(fixture.router,
			alertListPath+"?from=now-24h&limit=1", "", bearer(fixture.analystToken)))
		if got := alertTitles(first.Data); !slices.Equal(got, []string{"Delta alert"}) {
			t.Fatalf("first relative page titles = %v, want [Delta alert]", got)
		}
		if first.Pagination.NextCursor == nil {
			t.Fatal("relative page nextCursor = null, want a cursor")
		}

		second := decodeAlertList(t, get(fixture.router,
			alertListPath+"?from=now-24h&limit=1&cursor="+url.QueryEscape(*first.Pagination.NextCursor),
			"", bearer(fixture.analystToken)))
		if got := alertTitles(second.Data); !slices.Equal(got, []string{"Gamma alert"}) {
			t.Fatalf("second relative page titles = %v, want [Gamma alert]", got)
		}
	})

	t.Run("list item shape and case", func(t *testing.T) {
		body := decodeAlertList(t, get(fixture.router, alertListPath+"?limit=10", "", bearer(fixture.analystToken)))
		assertJSONKeys(t, body.Data[0], alertSummaryKeys)

		alpha := alertItemByTitle(t, body.Data, "Alpha alert")
		caseReference, ok := alpha["case"].(map[string]any)
		if !ok {
			t.Fatalf("alpha case = %v, want the linked case", alpha["case"])
		}
		assertJSONKeys(t, caseReference, []string{"caseNumber", "id"})
		if caseReference["caseNumber"] != float64(fixture.caseNumber) {
			t.Errorf("alpha case number = %v, want %d", caseReference["caseNumber"], fixture.caseNumber)
		}
		if alpha["outcome"] != "MALICIOUS" || alpha["closureReason"] != "CONFIRMED_THREAT" {
			t.Errorf("alpha outcome/closure = %v/%v, want MALICIOUS/CONFIRMED_THREAT", alpha["outcome"], alpha["closureReason"])
		}
		if beta := alertItemByTitle(t, body.Data, "Beta alert"); beta["case"] != nil {
			t.Errorf("beta case = %v, want null", beta["case"])
		}
	})

	t.Run("detail", func(t *testing.T) {
		response := get(fixture.router, alertListPath+"/"+fixture.alphaID, "", bearer(fixture.analystToken))
		if response.Code != http.StatusOK {
			t.Fatalf("GET alert detail = %d, want 200: %s", response.Code, response.Body)
		}
		assertNoStore(t, response)
		var detail map[string]any
		decodeJSON(t, response, &detail)
		assertJSONKeys(t, detail, alertDetailKeys)

		if detail["lastDetectionRunId"] != fixture.secondRunID {
			t.Errorf("lastDetectionRunId = %v, want the newest run %s", detail["lastDetectionRunId"], fixture.secondRunID)
		}
		linked := detail["linkedAlertIds"].([]any)
		if len(linked) != 1 || linked[0] != fixture.deltaID {
			t.Errorf("linkedAlertIds = %v, want [%s]", linked, fixture.deltaID)
		}

		subject := detail["subject"].(map[string]any)
		unmapped := subject["unmapped"].(map[string]any)
		for key := range alertSecretAdditions {
			if unmapped[key] != "[REDACTED]" {
				t.Errorf("subject.unmapped[%q] = %v, want [REDACTED]", key, unmapped[key])
			}
		}
		if unmapped["host"] != "web01" {
			t.Errorf("subject.unmapped.host = %v, want web01", unmapped["host"])
		}
		details := detail["details"].(map[string]any)
		if details["apiKey"] != "[REDACTED]" || details["host"] != "h" {
			t.Errorf("details = %v, want apiKey [REDACTED] and host h", details)
		}

		deltaResponse := get(fixture.router, alertListPath+"/"+fixture.deltaID, "", bearer(fixture.analystToken))
		if deltaResponse.Code != http.StatusOK {
			t.Fatalf("GET delta detail = %d, want 200: %s", deltaResponse.Code, deltaResponse.Body)
		}
		var delta map[string]any
		decodeJSON(t, deltaResponse, &delta)
		deltaLinks := delta["linkedAlertIds"].([]any)
		if len(deltaLinks) != 1 || deltaLinks[0] != fixture.alphaID {
			t.Errorf("delta linkedAlertIds = %v, want [%s]", deltaLinks, fixture.alphaID)
		}
	})

	t.Run("occurrences", func(t *testing.T) {
		body := decodeAlertList(t, get(fixture.router,
			alertListPath+"/"+fixture.alphaID+"/occurrences", "", bearer(fixture.analystToken)))
		if len(body.Data) != 2 {
			t.Fatalf("occurrences = %d, want 2", len(body.Data))
		}
		assertJSONKeys(t, body.Data[0], alertOccurrenceKeys)
		if body.Data[0]["detectionRunId"] != fixture.firstRunID {
			t.Errorf("first occurrence run = %v, want %s", body.Data[0]["detectionRunId"], fixture.firstRunID)
		}
		if body.Data[1]["detectionRunId"] != fixture.secondRunID {
			t.Errorf("second occurrence run = %v, want %s", body.Data[1]["detectionRunId"], fixture.secondRunID)
		}
		if body.Pagination.Limit != 50 || body.Pagination.NextCursor != nil {
			t.Errorf("occurrence pagination = %+v, want limit 50 and no cursor", body.Pagination)
		}
	})

	t.Run("evidence", func(t *testing.T) {
		body := decodeAlertList(t, get(fixture.router,
			alertListPath+"/"+fixture.alphaID+"/evidence", "", bearer(fixture.analystToken)))
		if len(body.Data) != 2 {
			t.Fatalf("evidence = %d, want 2", len(body.Data))
		}
		assertJSONKeys(t, body.Data[0], alertEvidenceKeys)

		cached := body.Data[0]
		if cached["dataset"] != "auth_events" || cached["ocsf"] == nil {
			t.Fatalf("cached evidence = dataset %v, ocsf %v, want auth_events and the event", cached["dataset"], cached["ocsf"])
		}
		ocsfEvent := cached["ocsf"].(map[string]any)
		unmapped := ocsfEvent["unmapped"].(map[string]any)
		for key := range alertSecretAdditions {
			if unmapped[key] != "[REDACTED]" {
				t.Errorf("ocsf.unmapped[%q] = %v, want [REDACTED]", key, unmapped[key])
			}
		}
		if unmapped["host"] != "web01" {
			t.Errorf("ocsf.unmapped.host = %v, want web01", unmapped["host"])
		}
		legacyKey := "u" + "dm"
		if _, present := cached[legacyKey]; present {
			t.Errorf("evidence JSON still has the legacy event key: %v", cached)
		}

		gone := body.Data[1]
		if gone["dataset"] != nil || gone["ocsf"] != nil {
			t.Errorf("expired evidence = dataset %v, ocsf %v, want both null", gone["dataset"], gone["ocsf"])
		}
		if gone["sourceId"] != "doc-2" {
			t.Errorf("expired evidence sourceId = %v, want doc-2", gone["sourceId"])
		}
	})

	t.Run("invalid filters", func(t *testing.T) {
		tests := []struct {
			name    string
			query   string
			message string
		}{
			{name: "scope", query: "?scope=mine", message: "invalid scope"},
			{name: "assignee", query: "?assignee=" + absentAlertID, message: "invalid assignee"},
			{name: "tag", query: "?tag=x", message: "invalid tag"},
			{name: "closed time field", query: "?timeField=closedAt&from=now-1d", message: "invalid timeField"},
			{name: "repeated status", query: "?status=OPEN&status=CLOSED", message: "invalid status"},
			{name: "limit", query: "?limit=abc", message: "invalid limit"},
			{name: "from", query: "?from=yesterday", message: "invalid from"},
			{name: "unknown parameter", query: "?unknown=1", message: "unknown query parameter: unknown"},
			{name: "tampered cursor", query: "?cursor=not-a-cursor", message: "invalid cursor"},
		}

		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				response := get(fixture.router, alertListPath+test.query, "", bearer(fixture.analystToken))
				if response.Code != http.StatusBadRequest {
					t.Fatalf("GET %s = %d, want 400: %s", test.query, response.Code, response.Body)
				}
				assertErrorCode(t, response, "VALIDATION_ERROR", test.message)
				assertNoStore(t, response)
			})
		}
	})

	t.Run("not found", func(t *testing.T) {
		for _, alertID := range []string{"not-a-uuid", absentAlertID} {
			for _, suffix := range []string{"", "/occurrences", "/evidence"} {
				target := alertListPath + "/" + alertID + suffix
				response := get(fixture.router, target, "", bearer(fixture.analystToken))
				if response.Code != http.StatusNotFound {
					t.Fatalf("GET %s = %d, want 404: %s", target, response.Code, response.Body)
				}
				assertErrorCode(t, response, "NOT_FOUND", "alert not found")
				assertNoStore(t, response)
			}
		}
	})
}

func apiAuthEvent(eventTime time.Time, unmapped map[string]any) ocsf.Event {
	event := ocsf.NewAuthentication(eventTime, ocsf.ActivityLogon)
	auth, _ := event.AsAuthentication()
	auth.User.Name = "alice"
	auth.DstEndpoint.Hostname = "web01"
	auth.StatusID = ocsf.StatusFailure
	auth.Unmapped = unmapped
	return event
}

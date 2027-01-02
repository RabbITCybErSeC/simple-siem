package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/api"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/cases"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"gorm.io/gorm"
)

const (
	contractPublicURL   = "http://127.0.0.1:8090"
	contractEmail       = "analyst@example.test"
	contractPassword    = "correct horse battery staple"
	contractDisplayName = "Alice Analyst"
	contractDirectory   = "src/api/contract"
	regenerateCommand   = `make test GO_TEST_ARGS="-run TestAPIContract ./web -args -update"`
)

var update = flag.Bool("update", false, "rewrite the API contract golden files")

// TestAPIContract records the browser auth and case responses from the real
// handlers and compares their shape with the files the frontend types are
// checked against.
func TestAPIContract(t *testing.T) {
	router, authService, casesService, db := newContractRouter(t)
	admin, err := authService.CreateAdmin(
		context.Background(), contractEmail, contractDisplayName, contractPassword,
	)
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}

	loginResponse := postLogin(router, contractPassword)
	if loginResponse.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/login = %d, want 200: %s", loginResponse.Code, loginResponse.Body)
	}
	assertNoSessionToken(t, loginResponse.Body.Bytes())
	checkContract(t, "login", loginResponse.Body.Bytes())

	sessionCookie := findSessionCookie(t, loginResponse)
	meResponse := getMe(router, sessionCookie)
	if meResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me = %d, want 200: %s", meResponse.Code, meResponse.Body)
	}
	checkContract(t, "me", meResponse.Body.Bytes())

	errorResponse := postLogin(router, "wrong password")
	if errorResponse.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/v1/auth/login with a wrong password = %d, want 401: %s", errorResponse.Code, errorResponse.Body)
	}
	checkContract(t, "error", errorResponse.Body.Bytes())

	eventTime := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	firstCase, secondCase := seedContractCases(t, db, casesService, eventTime)

	assignResponse := sendAuthed(
		router, sessionCookie, http.MethodPatch,
		"/api/v1/cases/"+firstCase.ID,
		fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, admin.ID, firstCase.Version),
	)
	if assignResponse.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/cases/%s = %d, want 200: %s", firstCase.ID, assignResponse.Code, assignResponse.Body)
	}

	closeResponse := sendAuthed(
		router, sessionCookie, http.MethodPost,
		"/api/v1/cases/"+firstCase.ID+"/close",
		fmt.Sprintf(`{"outcome":"MALICIOUS","closureReason":"CONFIRMED_THREAT","conclusion":"Confirmed brute force.","version":%d}`, firstCase.Version+1),
	)
	if closeResponse.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/cases/%s/close = %d, want 200: %s", firstCase.ID, closeResponse.Code, closeResponse.Body)
	}

	listResponse := sendAuthed(router, sessionCookie, http.MethodGet, "/api/v1/cases", "")
	if listResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cases = %d, want 200: %s", listResponse.Code, listResponse.Body)
	}
	checkContract(t, "cases-list", listResponse.Body.Bytes())

	countsResponse := sendAuthed(router, sessionCookie, http.MethodGet, "/api/v1/cases/counts", "")
	if countsResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cases/counts = %d, want 200: %s", countsResponse.Code, countsResponse.Body)
	}
	checkContract(t, "cases-counts", countsResponse.Body.Bytes())

	histogramTarget := fmt.Sprintf(
		"/api/v1/cases/histogram?from=%s&to=%s",
		eventTime.Format(time.RFC3339),
		eventTime.Add(2*time.Minute).Format(time.RFC3339),
	)
	histogramResponse := sendAuthed(router, sessionCookie, http.MethodGet, histogramTarget, "")
	if histogramResponse.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200: %s", histogramTarget, histogramResponse.Code, histogramResponse.Body)
	}
	checkContract(t, "cases-histogram", histogramResponse.Body.Bytes())

	detailResponse := sendAuthed(router, sessionCookie, http.MethodGet, fmt.Sprintf("/api/v1/cases/%d", firstCase.CaseNumber), "")
	if detailResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cases/%d = %d, want 200: %s", firstCase.CaseNumber, detailResponse.Code, detailResponse.Body)
	}
	checkContract(t, "case-detail", detailResponse.Body.Bytes())

	alertsResponse := sendAuthed(router, sessionCookie, http.MethodGet, "/api/v1/cases/"+firstCase.ID+"/alerts", "")
	if alertsResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cases/%s/alerts = %d, want 200: %s", firstCase.ID, alertsResponse.Code, alertsResponse.Body)
	}
	checkContract(t, "case-alerts", alertsResponse.Body.Bytes())

	timelineResponse := sendAuthed(router, sessionCookie, http.MethodGet, "/api/v1/cases/"+firstCase.ID+"/timeline", "")
	if timelineResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cases/%s/timeline = %d, want 200: %s", firstCase.ID, timelineResponse.Code, timelineResponse.Body)
	}
	checkContract(t, "case-timeline", timelineResponse.Body.Bytes())

	bulkCloseBody := fmt.Sprintf(
		`{"cases":[{"id":%q,"version":%d}],"outcome":"ACCEPTED","closureReason":"FALSE_POSITIVE","conclusion":"Expected test activity."}`,
		secondCase.ID, secondCase.Version,
	)
	bulkCloseResponse := sendAuthed(router, sessionCookie, http.MethodPost, "/api/v1/cases/bulk-close", bulkCloseBody)
	if bulkCloseResponse.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/cases/bulk-close = %d, want 200: %s", bulkCloseResponse.Code, bulkCloseResponse.Body)
	}
	checkContract(t, "cases-bulk-close", bulkCloseResponse.Body.Bytes())
}

func newContractRouter(t *testing.T) (http.Handler, *auth.Service, *cases.Service, *gorm.DB) {
	t.Helper()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	db := databasetest.New(t)
	authService, err := auth.NewService(
		context.Background(),
		db,
		auth.Settings{IdleTimeout: 30 * time.Minute, AbsoluteLifetime: 12 * time.Hour},
		logger,
	)
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	casesService := cases.NewService(db, contractPublicURL, 100)
	router := api.NewRouter(api.Dependencies{
		Logger:      logger,
		Auth:        authService,
		Cases:       casesService,
		PublicURL:   contractPublicURL,
		Development: true,
	})
	return router, authService, casesService, db
}

func seedContractCases(t *testing.T, db *gorm.DB, casesService *cases.Service, eventTime time.Time) (cases.CaseDetail, cases.CaseDetail) {
	t.Helper()
	ctx := context.Background()
	store := dataset.NewPostgresStore(db)
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return store.RegisterDataset(ctx, tx, dataset.Dataset{
			Name:            "contract_events",
			PipelineID:      "contract-pipeline",
			Retention:       30 * 24 * time.Hour,
			AllowedLateness: 0,
		})
	})
	if err != nil {
		t.Fatalf("RegisterDataset: %v", err)
	}

	firstKey := dataset.SourceKey{FetcherInstanceID: "contract", Index: "auth-2026", DocumentID: "doc-1"}
	secondKey := dataset.SourceKey{FetcherInstanceID: "contract", Index: "auth-2026", DocumentID: "doc-2"}
	firstEvent := ocsf.NewAuthentication(eventTime, ocsf.ActivityLogon)
	firstAuth, _ := firstEvent.AsAuthentication()
	firstAuth.User.Name = "alice"
	firstAuth.DstEndpoint.Hostname = "bastion-01"
	firstAuth.SrcEndpoint.IP = "198.51.100.42"
	firstAuth.StatusID = ocsf.StatusFailure
	firstEvent, firstProblems := ocsf.EnrichAndValidate(firstEvent)
	if len(firstProblems) != 0 {
		t.Fatalf("enrich first contract event: %v", firstProblems)
	}
	secondEvent := ocsf.NewAuthentication(eventTime.Add(30*time.Second), ocsf.ActivityLogon)
	secondAuth, _ := secondEvent.AsAuthentication()
	secondAuth.User.Name = "bob"
	secondAuth.DstEndpoint.Hostname = "bastion-02"
	secondAuth.SrcEndpoint.IP = "198.51.100.43"
	secondAuth.StatusID = ocsf.StatusSuccess
	secondEvent, secondProblems := ocsf.EnrichAndValidate(secondEvent)
	if len(secondProblems) != 0 {
		t.Fatalf("enrich second contract event: %v", secondProblems)
	}
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return store.WriteBatch(ctx, tx, "contract_events", dataset.Batch{
			RunID: "contract-run-1",
			Records: []dataset.Record{
				{Key: firstKey, EventTime: eventTime, Event: firstEvent, RunID: "contract-run-1"},
				{Key: secondKey, EventTime: eventTime.Add(30 * time.Second), Event: secondEvent, RunID: "contract-run-1"},
			},
			FetchWatermark: eventTime.Add(time.Minute),
		})
	})
	if err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}

	var runID string
	err = db.WithContext(ctx).Raw(`
		INSERT INTO detection_runs (detection_id, detection_version, status, window_start, window_end, revision, started_at)
		VALUES ('contract-brute-force', '1.0.0', 'OK', ?, ?, 1, ?)
		RETURNING id::text`, eventTime.Add(-15*time.Minute), eventTime.Add(time.Minute), eventTime,
	).Scan(&runID).Error
	if err != nil {
		t.Fatalf("insert detection_runs: %v", err)
	}

	alertService := alerts.Service{Hooks: casesService}
	policy := alerts.Policy{Mode: alerts.ModeAlwaysNew, MaxAlertSpan: 24 * time.Hour}
	proposals := []alerts.Proposal{
		{
			DetectionID:           "contract-brute-force",
			DetectionVersion:      "1.0.0",
			DetectionRunID:        runID,
			IdentityHash:          "contract-identity-1",
			IdentitySchemaVersion: 1,
			Identity:              map[string]*string{"user.name": new("alice")},
			Subject:               firstEvent,
			Summary:               "Brute force -> success",
			Details:               map[string]string{"failed_attempts": "10"},
			Severity:              alerts.SeverityHigh,
			Evidence:              []alerts.Evidence{{SourceKey: firstKey, EventTime: eventTime}},
		},
		{
			DetectionID:           "contract-ssh-login",
			DetectionVersion:      "1.0.0",
			DetectionRunID:        runID,
			IdentityHash:          "contract-identity-2",
			IdentitySchemaVersion: 1,
			Identity:              map[string]*string{"user.name": new("bob")},
			Subject:               secondEvent,
			Summary:               "Unusual SSH login",
			Details:               map[string]string{},
			Severity:              alerts.SeverityMedium,
			Evidence:              []alerts.Evidence{{SourceKey: secondKey, EventTime: eventTime.Add(30 * time.Second)}},
		},
	}
	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, proposal := range proposals {
			if _, applyErr := alertService.Apply(ctx, tx, policy, proposal); applyErr != nil {
				return applyErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("alerts.Apply: %v", err)
	}

	first, err := casesService.Get(ctx, "", "1")
	if err != nil {
		t.Fatalf("casesService.Get(1): %v", err)
	}
	second, err := casesService.Get(ctx, "", "2")
	if err != nil {
		t.Fatalf("casesService.Get(2): %v", err)
	}
	return first, second
}

func sendAuthed(router http.Handler, cookie *http.Cookie, method, target, body string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	request.AddCookie(cookie)
	if method != http.MethodGet {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Requested-With", "simple-siem")
		request.Header.Set("Origin", contractPublicURL)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func postLogin(router http.Handler, password string) *httptest.ResponseRecorder {
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, contractEmail, password)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Requested-With", "simple-siem")
	request.Header.Set("Origin", contractPublicURL)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func getMe(router http.Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func findSessionCookie(t *testing.T, response *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "simple_siem_session" {
			return cookie
		}
	}
	t.Fatalf("login set no simple_siem_session cookie: %s", response.Header())
	return nil
}

// assertNoSessionToken keeps a bearer token out of a golden file: the browser
// login puts the token in the cookie, not in the body.
func assertNoSessionToken(t *testing.T, body []byte) {
	t.Helper()
	var response map[string]any
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if _, found := response["sessionToken"]; found {
		t.Fatalf("browser login body contains sessionToken: %s", body)
	}
}

// checkContract normalizes volatile values and compares the response with its
// golden file, or rewrites the file with -update.
func checkContract(t *testing.T, name string, body []byte) {
	t.Helper()
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode %s response: %v", name, err)
	}
	normalized, err := json.MarshalIndent(normalize(decoded), "", "  ")
	if err != nil {
		t.Fatalf("encode %s response: %v", name, err)
	}
	normalized = append(normalized, '\n')

	path := filepath.Join(contractDirectory, name+".json")
	if *update {
		if err := os.MkdirAll(contractDirectory, 0o755); err != nil {
			t.Fatalf("create %s: %v", contractDirectory, err)
		}
		if err := os.WriteFile(path, normalized, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return
	}

	want, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing contract file %s; regenerate it with: %s", path, regenerateCommand)
	}
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(want) != string(normalized) {
		t.Fatalf(
			"%s is stale; review the shape change and run: %s\ndiff:\n%s",
			path, regenerateCommand, firstDifference(string(want), string(normalized)),
		)
	}
}

// normalize replaces volatile values with fixed placeholders of the same JSON
// type, leaving keys and every other value untouched.
func normalize(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			switch key {
			case "id":
				if raw, ok := item.(string); ok {
					switch {
					case strings.HasPrefix(raw, "ev_"):
						typed[key] = "ev_id"
					case strings.HasPrefix(raw, "ac_"):
						typed[key] = "ac_id"
					default:
						typed[key] = "user_id"
					}
				}
			case "alertId":
				if _, ok := item.(string); ok {
					typed[key] = "alert_id"
				}
			case "caseId":
				if _, ok := item.(string); ok {
					typed[key] = "case_id"
				}
			case "displayName":
				if _, ok := item.(string); ok {
					typed[key] = "User Name"
				}
			case "expiresAt", "createdAt", "updatedAt",
				"firstEventAt", "lastEventAt", "lastActivityAt", "closedAt",
				"at", "start", "event_timestamp":
				if _, ok := item.(string); ok {
					typed[key] = "2026-01-01T00:00:00Z"
				}
			case "time", "logged_time":
				if _, ok := item.(float64); ok {
					typed[key] = 0
				}
			default:
				typed[key] = normalize(item)
			}
		}
		return typed
	case []any:
		for index, item := range typed {
			typed[index] = normalize(item)
		}
		return typed
	default:
		return value
	}
}

func firstDifference(want, got string) string {
	wantLines := strings.Split(want, "\n")
	gotLines := strings.Split(got, "\n")
	for index := 0; index < max(len(wantLines), len(gotLines)); index++ {
		wantLine, gotLine := "", ""
		if index < len(wantLines) {
			wantLine = wantLines[index]
		}
		if index < len(gotLines) {
			gotLine = gotLines[index]
		}
		if wantLine != gotLine {
			return fmt.Sprintf("line %d:\n- %s\n+ %s", index+1, wantLine, gotLine)
		}
	}
	return "(no line differs)"
}

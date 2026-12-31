package api_test

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"gorm.io/gorm"
)

var (
	detectionHistoryKeys = []string{
		"alertsCreated", "alertsMerged", "durationMs", "error", "finishedAt",
		"id", "mode", "proposals", "proposalsDeduplicated", "revision", "rowsRead",
		"startedAt", "status", "trigger", "windowEnd", "windowStart",
	}
	detectionRuntimeKeys = []string{"changedAt", "id", "reason", "status", "version"}
)

func insertApiHistoryRun(t *testing.T, database *gorm.DB, detectionID, windowStatus, mode string,
	startedAt time.Time, revision int, runError string) string {
	t.Helper()
	var errorValue any
	if runError != "" {
		errorValue = runError
	}
	windowEnd := startedAt.Add(15 * time.Minute)
	var id string
	err := database.Raw(`
		INSERT INTO detection_runs (detection_id, detection_version, status, window_start, window_end,
		                            revision, rows_read, proposals, mode, trigger, alerts_created,
		                            alerts_merged, proposals_deduplicated, error, started_at, finished_at)
		VALUES (?, '1.0.0', ?, ?, ?, ?, 12, 1, ?, 'SCHEDULED', 1, 0, 0, ?, ?, ?)
		RETURNING id::text`,
		detectionID, windowStatus, windowEnd.Add(-15*time.Minute), windowEnd, revision,
		mode, errorValue, startedAt, startedAt.Add(842*time.Millisecond)).Scan(&id).Error
	if err != nil {
		t.Fatalf("insert history run: %v", err)
	}
	return id
}

type testPagination struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"pageSize"`
	TotalItems int64 `json:"totalItems"`
	TotalPages int   `json:"totalPages"`
}

func TestDetectionHistoryIsBoundedAndSanitized(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader, roleService)
	base := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	ids := make([]string, 0, 25)
	for index := 0; index < 25; index++ {
		startedAt := base.Add(time.Duration(index) * time.Minute)
		status, mode, runError := "OK", "ENABLED", ""
		switch index {
		case 24:
			status, mode, runError = "FAILED", "SHADOW", "internal detail\ngoroutine 1 [running]"
		case 23:
			status, mode, runError = "OK", "SHADOW", ""
		case 22:
			status, mode, runError = "FAILED", "SHADOW", detection.SkipReasonDisabled
		}
		ids = append(ids, insertApiHistoryRun(t, fixture.db, runtimeDetectionID,
			status, mode, startedAt, 1, runError))
	}
	if err := fixture.db.Exec(`
		INSERT INTO detection_runtime (detection_id, status, reason)
		VALUES (?, 'DISABLED', 'history test')`, runtimeDetectionID).Error; err != nil {
		t.Fatalf("disable detection after recorded runs: %v", err)
	}

	response := sendJSONWithHeaders(fixture.router, http.MethodGet,
		"/api/v1/detections/"+runtimeDetectionID+"/runs?page=1&pageSize=10",
		bearer(fixture.token(t, roleReader)), "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET detection history = %d: %s", response.Code, response.Body)
	}
	var page struct {
		Data       []map[string]any `json:"data"`
		Pagination testPagination   `json:"pagination"`
	}
	decodeJSON(t, response, &page)
	if len(page.Data) != 10 || page.Pagination.Page != 1 || page.Pagination.PageSize != 10 ||
		page.Pagination.TotalItems != 25 || page.Pagination.TotalPages != 3 {
		t.Fatalf("history page = %d rows, pagination %+v; want 10 rows and 25/3", len(page.Data), page.Pagination)
	}
	assertJSONKeys(t, page.Data[0], detectionHistoryKeys)
	if page.Data[0]["id"] != ids[24] || page.Data[0]["status"] != "FAILED" ||
		page.Data[0]["mode"] != "SHADOW" {
		t.Errorf("newest history row = %v, want recorded SHADOW failure", page.Data[0])
	}
	if page.Data[0]["error"] != "detection evaluation failed" {
		t.Errorf("raw failure error = %v, want sanitized message", page.Data[0]["error"])
	}
	if page.Data[1]["error"] != nil || page.Data[1]["mode"] != "SHADOW" {
		t.Errorf("second row = %v, want successful SHADOW run", page.Data[1])
	}
	if page.Data[2]["error"] != detection.SkipReasonDisabled {
		t.Errorf("skip row error = %v, want %q", page.Data[2]["error"], detection.SkipReasonDisabled)
	}
	if page.Data[3]["mode"] != "ENABLED" {
		t.Errorf("older recorded run mode = %v, want ENABLED after the mode change", page.Data[3]["mode"])
	}
	if strings.Contains(response.Body.String(), "goroutine") || strings.Contains(response.Body.String(), "internal detail") {
		t.Errorf("history body leaked raw failure detail: %s", response.Body)
	}

	third := sendJSONWithHeaders(fixture.router, http.MethodGet,
		"/api/v1/detections/"+runtimeDetectionID+"/runs?page=3&pageSize=10",
		bearer(fixture.token(t, roleReader)), "")
	if third.Code != http.StatusOK {
		t.Fatalf("GET detection history page 3 = %d: %s", third.Code, third.Body)
	}
	var lastPage struct {
		Data       []map[string]any `json:"data"`
		Pagination testPagination   `json:"pagination"`
	}
	decodeJSON(t, third, &lastPage)
	if len(lastPage.Data) != 5 || lastPage.Data[4]["id"] != ids[0] {
		t.Errorf("page 3 = %d rows ending %v, want oldest run %s", len(lastPage.Data), lastPage.Data, ids[0])
	}

	for _, query := range []string{
		"?page=0", "?page=100001", "?pageSize=0", "?pageSize=51", "?pageSize=nope", "?limit=1",
	} {
		invalid := sendJSONWithHeaders(fixture.router, http.MethodGet,
			"/api/v1/detections/"+runtimeDetectionID+"/runs"+query,
			bearer(fixture.token(t, roleReader)), "")
		if invalid.Code != http.StatusBadRequest {
			t.Errorf("GET history%s = %d, want 400: %s", query, invalid.Code, invalid.Body)
		}
	}
	unknown := sendJSONWithHeaders(fixture.router, http.MethodGet,
		"/api/v1/detections/missing/runs", bearer(fixture.token(t, roleReader)), "")
	if unknown.Code != http.StatusNotFound {
		t.Errorf("GET history for unknown detection = %d, want 404", unknown.Code)
	}
	service := sendJSONWithHeaders(fixture.router, http.MethodGet,
		"/api/v1/detections/"+runtimeDetectionID+"/runs",
		bearer(fixture.token(t, roleService)), "")
	if service.Code != http.StatusForbidden {
		t.Errorf("GET history as SERVICE = %d, want 403: %s", service.Code, service.Body)
	}
}

func TestDetectionReadsExposeRuntimeVersion(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader)
	read := func() map[string]any {
		response := sendJSONWithHeaders(fixture.router, http.MethodGet,
			"/api/v1/detections/"+runtimeDetectionID, bearer(fixture.token(t, roleReader)), "")
		if response.Code != http.StatusOK {
			t.Fatalf("GET detection = %d: %s", response.Code, response.Body)
		}
		var item map[string]any
		decodeJSON(t, response, &item)
		return item
	}
	if item := read(); item["version"] != float64(0) {
		t.Errorf("version before any runtime row = %v, want 0", item["version"])
	}
	if err := fixture.db.Exec(`
		INSERT INTO detection_runtime (detection_id, status, reason, version)
		VALUES (?, 'SHADOW', 'fixture', 4)`, runtimeDetectionID).Error; err != nil {
		t.Fatalf("insert runtime row: %v", err)
	}
	if item := read(); item["version"] != float64(4) {
		t.Errorf("version after runtime row = %v, want 4", item["version"])
	}
}

func TestDetectionModeControlsDenyAndValidateWithoutSideEffects(t *testing.T) {
	fixture := newRuntimeFixture(t, roleReader, roleAnalyst, roleSecurity, roleService)
	validEnable := `{"mode":"SHADOW","reason":"Investigate quieter","version":0}`
	validDisable := `{"reason":"Stop noisy rule","version":0}`

	for _, role := range []string{roleReader, roleAnalyst, roleService} {
		denials := permissionDenialOccurrences(t, fixture.db)
		for _, target := range []string{"enable", "disable"} {
			body := validEnable
			if target == "disable" {
				body = validDisable
			}
			response := sendJSONWithHeaders(fixture.router, http.MethodPost,
				"/api/v1/detections/"+runtimeDetectionID+"/"+target,
				bearer(fixture.token(t, role)), body)
			if response.Code != http.StatusForbidden {
				t.Errorf("%s %s = %d, want 403: %s", role, target, response.Code, response.Body)
			}
		}
		if got := permissionDenialOccurrences(t, fixture.db); got != denials+2 {
			t.Errorf("%s denials = %d, want %d", role, got, denials+2)
		}
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runtime"); count != 0 {
		t.Errorf("denied calls wrote %d runtime rows, want 0", count)
	}
	if count := countRows(t, fixture.db,
		"SELECT count(*) FROM audit_events WHERE event_name = 'simple_siem.detection.status_changed'"); count != 0 {
		t.Errorf("denied calls wrote %d status audits, want 0", count)
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM event_outbox"); count != 0 {
		t.Errorf("denied calls wrote %d outbox rows, want 0", count)
	}

	invalidBodies := []struct {
		name   string
		target string
		body   string
		status int
		code   string
	}{
		{name: "blank reason", target: "enable", body: `{"mode":"SHADOW","reason":"   ","version":0}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "missing reason", target: "disable", body: `{"version":0}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "long reason", target: "disable", body: `{"reason":"` + strings.Repeat("a", 501) + `","version":0}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "control reason", target: "disable", body: `{"reason":"bad\u0000reason","version":0}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "invalid mode", target: "enable", body: `{"mode":"DISABLED","reason":"x","version":0}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "invalid resume", target: "enable", body: `{"mode":"SHADOW","reason":"x","resumeFrom":"LATER","version":0}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "missing version", target: "disable", body: `{"reason":"x"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "negative version", target: "disable", body: `{"reason":"x","version":-1}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "unknown field", target: "disable", body: `{"reason":"x","version":0,"extra":true}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "cancel running unsupported", target: "disable", body: `{"reason":"x","version":0,"cancelRunning":true}`, status: 409, code: "STATE_CONFLICT"},
		{name: "unchanged mode", target: "enable", body: `{"mode":"ENABLED","reason":"x","version":0}`, status: 409, code: "STATE_CONFLICT"},
		{name: "stale version", target: "disable", body: `{"reason":"x","version":7}`, status: 409, code: "VERSION_CONFLICT"},
	}
	for _, test := range invalidBodies {
		t.Run(test.name, func(t *testing.T) {
			response := sendJSONWithHeaders(fixture.router, http.MethodPost,
				"/api/v1/detections/"+runtimeDetectionID+"/"+test.target,
				bearer(fixture.token(t, roleSecurity)), test.body)
			if response.Code != test.status {
				t.Fatalf("POST %s = %d, want %d: %s", test.target, response.Code, test.status, response.Body)
			}
			assertErrorCode(t, response, test.code, "")
		})
	}
	unknown := sendJSONWithHeaders(fixture.router, http.MethodPost,
		"/api/v1/detections/missing/enable",
		bearer(fixture.token(t, roleSecurity)), validEnable)
	if unknown.Code != http.StatusNotFound {
		t.Errorf("POST unknown detection mode = %d, want 404", unknown.Code)
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runtime"); count != 0 {
		t.Errorf("rejected calls wrote %d runtime rows, want 0", count)
	}
	if count := countRows(t, fixture.db,
		"SELECT count(*) FROM audit_events WHERE event_name = 'simple_siem.detection.status_changed'"); count != 0 {
		t.Errorf("rejected calls wrote %d status audits, want 0", count)
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM event_outbox"); count != 0 {
		t.Errorf("rejected calls wrote %d outbox rows, want 0", count)
	}
}

func TestDetectionModeControlsTransitionAuditAndHistory(t *testing.T) {
	fixture := newRuntimeFixture(t, roleSecurity)
	token := fixture.token(t, roleSecurity)
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	priorRun := insertApiHistoryRun(t, fixture.db, runtimeDetectionID, "OK", "ENABLED", base, 1, "")

	shadow := sendJSONWithHeaders(fixture.router, http.MethodPost,
		"/api/v1/detections/"+runtimeDetectionID+"/enable", bearer(token),
		`{"mode":"SHADOW","reason":"  Observe first  ","version":0}`)
	if shadow.Code != http.StatusOK {
		t.Fatalf("POST enable SHADOW = %d: %s", shadow.Code, shadow.Body)
	}
	var state map[string]any
	decodeJSON(t, shadow, &state)
	assertJSONKeys(t, state, detectionRuntimeKeys)
	if state["id"] != runtimeDetectionID || state["status"] != "SHADOW" ||
		state["reason"] != "Observe first" || state["version"] != float64(1) ||
		state["changedAt"] == "" {
		t.Errorf("shadow response = %v", state)
	}

	disabled := sendJSONWithHeaders(fixture.router, http.MethodPost,
		"/api/v1/detections/"+runtimeDetectionID+"/disable", bearer(token),
		`{"reason":"Noisy after upgrade","version":1}`)
	if disabled.Code != http.StatusOK {
		t.Fatalf("POST disable = %d: %s", disabled.Code, disabled.Body)
	}
	decodeJSON(t, disabled, &state)
	if state["status"] != "DISABLED" || state["version"] != float64(2) ||
		state["reason"] != "Noisy after upgrade" {
		t.Errorf("disable response = %v", state)
	}

	enabled := sendJSONWithHeaders(fixture.router, http.MethodPost,
		"/api/v1/detections/"+runtimeDetectionID+"/enable", bearer(token),
		`{"mode":"ENABLED","reason":"Threshold tuned","resumeFrom":"NOW","version":2}`)
	if enabled.Code != http.StatusOK {
		t.Fatalf("POST enable ENABLED = %d: %s", enabled.Code, enabled.Body)
	}
	decodeJSON(t, enabled, &state)
	if state["status"] != "ENABLED" || state["version"] != float64(3) ||
		state["reason"] != "Threshold tuned" {
		t.Errorf("enable response = %v", state)
	}
	var skipBefore *time.Time
	if err := fixture.db.Raw(
		"SELECT skip_before FROM detection_runtime WHERE detection_id = ?", runtimeDetectionID,
	).Scan(&skipBefore).Error; err != nil {
		t.Fatalf("read skip_before: %v", err)
	}
	if skipBefore == nil || !skipBefore.Equal(skipBefore.UTC().Truncate(5*time.Minute)) {
		t.Errorf("skip_before = %v, want aligned resume boundary", skipBefore)
	}

	detectionRead := sendJSONWithHeaders(fixture.router, http.MethodGet,
		"/api/v1/detections/"+runtimeDetectionID, bearer(token), "")
	var item map[string]any
	decodeJSON(t, detectionRead, &item)
	if item["status"] != "ENABLED" || item["version"] != float64(3) {
		t.Errorf("detection after mode changes = status %v version %v", item["status"], item["version"])
	}
	history := sendJSONWithHeaders(fixture.router, http.MethodGet,
		"/api/v1/detections/"+runtimeDetectionID+"/runs", bearer(token), "")
	var historyBody struct {
		Data []map[string]any `json:"data"`
	}
	decodeJSON(t, history, &historyBody)
	if len(historyBody.Data) != 1 || historyBody.Data[0]["id"] != priorRun ||
		historyBody.Data[0]["mode"] != "ENABLED" {
		t.Errorf("history after mode changes = %v, want the prior ENABLED run intact", historyBody.Data)
	}

	audits := countRows(t, fixture.db, `
		SELECT count(*) FROM audit_events
		WHERE event_name = 'simple_siem.detection.status_changed' AND target_id = ?`, runtimeDetectionID)
	if audits != 3 {
		t.Errorf("status audit events = %d, want 3", audits)
	}
	var auditRow struct {
		EventCategory string `gorm:"column:event_category"`
		EventOutcome  string `gorm:"column:event_outcome"`
		ActorType     string `gorm:"column:actor_type"`
		ActorID       string `gorm:"column:actor_id"`
		TargetType    string `gorm:"column:target_type"`
		Action        string `gorm:"column:action"`
		Changes       string `gorm:"column:changes"`
	}
	err := fixture.db.Raw(`
		SELECT event_category, event_outcome, actor_type, actor_id::text AS actor_id,
		       target_type, action, changes::text AS changes
		FROM audit_events
		WHERE event_name = 'simple_siem.detection.status_changed' AND target_id = ?
		ORDER BY created_at DESC LIMIT 1`, runtimeDetectionID).Scan(&auditRow).Error
	if err != nil {
		t.Fatalf("read latest mode audit: %v", err)
	}
	if auditRow.EventCategory != "DETECTION" || auditRow.EventOutcome != "SUCCESS" ||
		auditRow.ActorType != "USER" || auditRow.TargetType != "DETECTION" ||
		auditRow.Action != "update" || auditRow.ActorID == "" {
		t.Errorf("latest mode audit = %+v", auditRow)
	}
	for _, want := range []string{`"from": "DISABLED"`, `"to": "ENABLED"`, `"reason": "Threshold tuned"`} {
		if !strings.Contains(auditRow.Changes, want) {
			t.Errorf("latest audit changes %s missing %s", auditRow.Changes, want)
		}
	}
	if outbox := countRows(t, fixture.db, `
		SELECT count(*) FROM event_outbox
		WHERE type = 'detection.status_changed' AND subject_id = ?`, runtimeDetectionID); outbox != 3 {
		t.Errorf("status outbox rows = %d, want 3", outbox)
	}
}

func TestDetectionModeControlsConcurrentRequestsOneWins(t *testing.T) {
	fixture := newRuntimeFixture(t, roleSecurity)
	token := fixture.token(t, roleSecurity)
	type result struct {
		status int
		code   string
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	var waitGroup sync.WaitGroup
	for _, request := range []struct{ target, body string }{
		{"enable", `{"mode":"SHADOW","reason":"Concurrent shadow","version":0}`},
		{"disable", `{"reason":"Concurrent disable","version":0}`},
	} {
		waitGroup.Add(1)
		go func(target, body string) {
			defer waitGroup.Done()
			<-start
			response := sendJSONWithHeaders(fixture.router, http.MethodPost,
				"/api/v1/detections/"+runtimeDetectionID+"/"+target, bearer(token), body)
			var bodyError struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if response.Code != http.StatusOK {
				decodeJSON(t, response, &bodyError)
			}
			results <- result{status: response.Code, code: bodyError.Error.Code}
		}(request.target, request.body)
	}
	close(start)
	waitGroup.Wait()
	close(results)

	var successes, conflicts int
	for item := range results {
		switch item.status {
		case http.StatusOK:
			successes++
		case http.StatusConflict:
			conflicts++
			if item.code != "VERSION_CONFLICT" {
				t.Errorf("conflict code = %q, want VERSION_CONFLICT", item.code)
			}
		default:
			t.Errorf("concurrent mode response = %d/%s", item.status, item.code)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent results = %d success, %d conflict; want 1 and 1", successes, conflicts)
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runtime"); count != 1 {
		t.Errorf("runtime rows = %d, want 1", count)
	}
	if count := countRows(t, fixture.db, `
		SELECT count(*) FROM audit_events
		WHERE event_name = 'simple_siem.detection.status_changed'`); count != 1 {
		t.Errorf("status audit events = %d, want 1", count)
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM event_outbox"); count != 1 {
		t.Errorf("outbox rows = %d, want 1", count)
	}
}

func TestDetectionModeControlsRollBackOnAuditFailure(t *testing.T) {
	fixture := newRuntimeFixture(t, roleSecurity)
	token := fixture.token(t, roleSecurity)
	err := fixture.db.Exec(`
		CREATE FUNCTION fail_detection_audit() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = 'simple_siem.detection.status_changed' THEN
				RAISE EXCEPTION 'audit unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
		CREATE TRIGGER fail_detection_audit BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_detection_audit();`).Error
	if err != nil {
		t.Fatalf("install failing audit trigger: %v", err)
	}

	response := sendJSONWithHeaders(fixture.router, http.MethodPost,
		"/api/v1/detections/"+runtimeDetectionID+"/disable", bearer(token),
		`{"reason":"Must roll back","version":0}`)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("POST disable with failing audit = %d, want 500: %s", response.Code, response.Body)
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM detection_runtime"); count != 0 {
		t.Errorf("runtime rows after audit failure = %d, want 0", count)
	}
	if count := countRows(t, fixture.db, `
		SELECT count(*) FROM audit_events
		WHERE event_name = 'simple_siem.detection.status_changed'`); count != 0 {
		t.Errorf("status audit events after failure = %d, want 0", count)
	}
	if count := countRows(t, fixture.db, "SELECT count(*) FROM event_outbox"); count != 0 {
		t.Errorf("outbox rows after failure = %d, want 0", count)
	}
	read := sendJSONWithHeaders(fixture.router, http.MethodGet,
		"/api/v1/detections/"+runtimeDetectionID, bearer(token), "")
	var item map[string]any
	decodeJSON(t, read, &item)
	if item["status"] != "ENABLED" || item["version"] != float64(0) {
		t.Errorf("detection after audit failure = status %v version %v, want ENABLED v0",
			item["status"], item["version"])
	}
}

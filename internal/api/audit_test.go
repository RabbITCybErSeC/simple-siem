package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"gorm.io/gorm"
)

type auditBody struct {
	ID             string         `json:"id"`
	EventName      string         `json:"eventName"`
	EventCategory  string         `json:"eventCategory"`
	EventOutcome   string         `json:"eventOutcome"`
	ActorType      string         `json:"actorType"`
	ActorID        *string        `json:"actorId"`
	ActorSessionID *string        `json:"actorSessionId"`
	RequestID      string         `json:"requestId"`
	TraceID        string         `json:"traceId"`
	SourceIP       *string        `json:"sourceIp"`
	TargetType     string         `json:"targetType"`
	TargetID       string         `json:"targetId"`
	Action         string         `json:"action"`
	Changes        map[string]any `json:"changes"`
	Redactions     []string       `json:"redactions"`
	CreatedAt      string         `json:"createdAt"`
}

type auditListBody struct {
	Data       []auditBody    `json:"data"`
	Pagination paginationBody `json:"pagination"`
}

func TestAuditListFiltersByActorAndTime(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	first, _ := apiAdmin(t, router, service)
	second, err := service.CreateAdmin(
		context.Background(), "auditor@example.com", "Auditor", "auditor horse battery",
	)
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	token := loginTokenFor(t, router, "auditor@example.com", "auditor horse battery")
	loginTokenFor(t, router, "auditor@example.com", "auditor horse battery")

	if err := database.Exec(
		"UPDATE audit_events SET created_at = now() - interval '2 days' WHERE actor_id = ?", first.UserID,
	).Error; err != nil {
		t.Fatalf("age the first actor's events: %v", err)
	}
	if err := database.Exec(
		"UPDATE audit_events SET created_at = now() - interval '1 day' WHERE actor_id = ?", second.ID,
	).Error; err != nil {
		t.Fatalf("age the second actor's events: %v", err)
	}
	createdAfter := time.Now().Add(-36 * time.Hour).UTC().Format(time.RFC3339)

	target := "/api/v1/audit-events?actorId=" + second.ID + "&createdAfter=" + url.QueryEscape(createdAfter)
	response := get(router, target, "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET audit events = %d, want 200: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	var list auditListBody
	decodeJSON(t, response, &list)
	if len(list.Data) < 2 {
		t.Fatalf("filtered list returned %d events, want both logins", len(list.Data))
	}
	after, err := time.Parse(time.RFC3339, createdAfter)
	if err != nil {
		t.Fatalf("parse createdAfter: %v", err)
	}
	for index, event := range list.Data {
		if event.ActorID == nil || *event.ActorID != second.ID {
			t.Errorf("event %d actor = %v, want %q", index, event.ActorID, second.ID)
		}
		createdAt, err := time.Parse(time.RFC3339, event.CreatedAt)
		if err != nil {
			t.Fatalf("event createdAt %q is not RFC 3339: %v", event.CreatedAt, err)
		}
		if createdAt.Before(after) {
			t.Errorf("event %d createdAt %s is before createdAfter %s", index, createdAt, after)
		}
		if index > 0 {
			previous, _ := time.Parse(time.RFC3339, list.Data[index-1].CreatedAt)
			if createdAt.After(previous) {
				t.Errorf("events are not newest first: %s then %s", previous, createdAt)
			}
		}
	}
	if list.Pagination.TotalItems != int64(len(list.Data)) {
		t.Errorf("pagination totalItems = %d, want %d", list.Pagination.TotalItems, len(list.Data))
	}

	response = get(router, "/api/v1/audit-events?eventName=simple_siem.auth.login", "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("filter by eventName = %d, want 200: %s", response.Code, response.Body)
	}
	decodeJSON(t, response, &list)
	for _, event := range list.Data {
		if event.EventName != "simple_siem.auth.login" {
			t.Errorf("eventName filter returned %q", event.EventName)
		}
	}
}

func TestAuditListValidation(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	_, token := apiAdmin(t, router, service)

	tests := []struct {
		name        string
		query       string
		wantMessage string
	}{
		{name: "malformed time", query: "?createdAfter=yesterday", wantMessage: "createdAfter"},
		{name: "page size over the maximum", query: "?pageSize=1000", wantMessage: "pageSize"},
		{name: "page over the maximum", query: "?page=9223372036854775807", wantMessage: "page"},
		{name: "unknown outcome", query: "?eventOutcome=MAYBE", wantMessage: "eventOutcome"},
		{name: "unknown parameter", query: "?sort=createdAt", wantMessage: "sort"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := get(router, "/api/v1/audit-events"+test.query, "", bearer(token))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("GET /api/v1/audit-events%s = %d, want 400: %s", test.query, response.Code, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, "VALIDATION_ERROR", test.wantMessage)
		})
	}

	response := get(router, "/api/v1/audit-events?eventOutcome=SUCCESS", "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit-events?eventOutcome=SUCCESS = %d, want 200: %s", response.Code, response.Body)
	}
}

func TestGetAuditEvent(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	_, token := apiAdmin(t, router, service)

	var eventID string
	if err := database.Raw(
		"SELECT id::text FROM audit_events ORDER BY created_at DESC LIMIT 1",
	).Scan(&eventID).Error; err != nil {
		t.Fatalf("read an audit event id: %v", err)
	}
	if eventID == "" {
		t.Fatal("no audit events exist")
	}

	response := get(router, "/api/v1/audit-events/"+eventID, "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET audit event = %d, want 200: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	var event auditBody
	decodeJSON(t, response, &event)
	if event.ID != eventID || event.EventName == "" || event.Action == "" {
		t.Errorf("audit event = %+v, want the stored event", event)
	}
	if _, err := time.Parse(time.RFC3339, event.CreatedAt); err != nil {
		t.Errorf("createdAt %q is not RFC 3339: %v", event.CreatedAt, err)
	}
	if event.Redactions == nil {
		t.Error("redactions = null, want an array")
	}

	for _, id := range []string{"not-a-uuid", newTestUUID()} {
		response := get(router, "/api/v1/audit-events/"+id, "", bearer(token))
		if response.Code != http.StatusNotFound {
			t.Fatalf("GET audit event %s = %d, want 404: %s", id, response.Code, response.Body)
		}
		assertErrorCode(t, response, "NOT_FOUND", "audit event not found")
	}
}

func TestAuditRedactionReadBack(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, token := apiAdmin(t, router, service)
	const secret = "super-secret-value"

	err := database.Transaction(func(tx *gorm.DB) error {
		return audit.Record(tx, audit.Event{
			EventName:     "test.redaction",
			EventCategory: "TEST",
			EventOutcome:  "SUCCESS",
			ActorType:     "SYSTEM",
			TargetType:    "USER",
			TargetID:      admin.UserID,
			Action:        "test",
			Changes:       map[string]any{"password": secret, "note": "visible"},
		})
	})
	if err != nil {
		t.Fatalf("record the redaction event: %v", err)
	}

	var eventID string
	if err := database.Raw(
		"SELECT id::text FROM audit_events WHERE event_name = 'test.redaction'",
	).Scan(&eventID).Error; err != nil {
		t.Fatalf("read the redaction event id: %v", err)
	}
	response := get(router, "/api/v1/audit-events/"+eventID, "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET the redaction event = %d, want 200: %s", response.Code, response.Body)
	}
	var event auditBody
	decodeJSON(t, response, &event)
	if event.Changes["password"] != "[REDACTED]" {
		t.Errorf("changes.password = %v, want [REDACTED]", event.Changes["password"])
	}
	if event.Changes["note"] != "visible" {
		t.Errorf("changes.note = %v, want visible", event.Changes["note"])
	}
	if !slices.Contains(event.Redactions, "changes.password") {
		t.Errorf("redactions = %v, want changes.password", event.Redactions)
	}
	if body := response.Body.String(); strings.Contains(body, secret) {
		t.Errorf("response leaks the secret: %s", body)
	}
}

func TestPermissionDenialsAcrossReplicas(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, adminToken := apiAdmin(t, router, service)
	const routeTemplate = "/api/v1/users/:userId"
	const burst = 3
	const maxAttempts = 5

	// Buckets use PostgreSQL's UTC minute. A retry uses a fresh analyst so a
	// wall-clock minute rollover between requests cannot fail a same-minute
	// assertion.
	for attempt := 1; ; attempt++ {
		if attempt > maxAttempts {
			t.Fatal("could not complete permission denial burst within one UTC minute")
		}
		analyst, analystActor, token := createAnalystSession(
			t, router, service, admin,
			fmt.Sprintf("denied-analyst-%d@example.com", attempt),
			"analyst horse battery",
		)
		minute := postgresMinute(t, database)
		requestIDs := make([]string, burst)
		responses := make([]*httptest.ResponseRecorder, burst)
		var wait sync.WaitGroup
		start := make(chan struct{})
		for index := range burst {
			requestIDs[index] = fmt.Sprintf("denial-%d", index)
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				headers := map[string]string{
					"Authorization": "Bearer " + token,
					"X-Request-Id":  requestIDs[index],
				}
				responses[index] = send(router, http.MethodGet,
					"/api/v1/users/"+newTestUUID(), fmt.Sprintf("192.0.2.%d:1234", 20+index), headers)
			}()
		}
		close(start)
		wait.Wait()
		if postgresMinute(t, database) != minute {
			continue
		}
		for index, response := range responses {
			if response.Code != http.StatusForbidden {
				t.Fatalf("concurrent denial %d = %d, want 403: %s", index, response.Code, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, "FORBIDDEN", "permission denied")
		}

		list := listPermissionDenials(t, router, adminToken, analyst.User.ID, routeTemplate, http.MethodGet)
		if len(list.Data) != 1 || list.Pagination.TotalItems != 1 {
			t.Fatalf("permission denials = %d events (total %d), want 1", len(list.Data), list.Pagination.TotalItems)
		}
		event := list.Data[0]
		if got := auditBodyCount(t, event); got != burst {
			t.Errorf("denial count = %d, want %d", got, burst)
		}
		if event.ActorID == nil || *event.ActorID != analyst.User.ID ||
			event.ActorSessionID == nil || *event.ActorSessionID != analystActor.SessionID ||
			event.TargetID != routeTemplate || event.Action != http.MethodGet ||
			event.EventOutcome != "DENIED" || !slices.Contains(requestIDs, event.RequestID) {
			t.Errorf("denial attribution = %+v, want actor %q session %q route %q GET DENIED request in %v",
				event, analyst.User.ID, analystActor.SessionID, routeTemplate, requestIDs)
		}

		detail := get(router, "/api/v1/audit-events/"+event.ID, "", bearer(adminToken))
		if detail.Code != http.StatusOK {
			t.Fatalf("GET audit event = %d, want 200: %s", detail.Code, detail.Body)
		}
		var detailEvent auditBody
		decodeJSON(t, detail, &detailEvent)
		if got := auditBodyCount(t, detailEvent); got != burst || detailEvent.RequestID != event.RequestID {
			t.Errorf("audit detail = count %d request %q, want count %d request %q",
				got, detailEvent.RequestID, burst, event.RequestID)
		}
		break
	}

	t.Run("audit insert failure stays denied without an orphan counter", func(t *testing.T) {
		router, service, database, logs := newAPIRouter(t)
		admin, _ := apiAdmin(t, router, service)
		const email, password = "failed-audit@example.com", "failed audit horse battery"
		_, _, token := createAnalystSession(t, router, service, admin, email, password)
		if err := database.Exec(`
			CREATE FUNCTION reject_permission_denial() RETURNS trigger AS $$
			BEGIN
				IF NEW.event_name = 'simple_siem.auth.permission_denied' THEN
					RAISE EXCEPTION 'audit insert rejected';
				END IF;
				RETURN NEW;
			END
			$$ LANGUAGE plpgsql`).Error; err != nil {
			t.Fatalf("create audit rejection function: %v", err)
		}
		if err := database.Exec(`
			CREATE TRIGGER reject_permission_denial_audit BEFORE INSERT ON audit_events
			FOR EACH ROW EXECUTE FUNCTION reject_permission_denial()`).Error; err != nil {
			t.Fatalf("create audit rejection trigger: %v", err)
		}
		response := send(router, http.MethodGet, "/api/v1/users/"+newTestUUID(), "192.0.2.65:1234",
			map[string]string{
				"Authorization": "Bearer " + token,
				"X-Request-Id":  "failed-audit-request",
			})
		if response.Code != http.StatusForbidden {
			t.Fatalf("denial with failed audit = %d, want 403: %s", response.Code, response.Body)
		}
		assertNoStore(t, response)
		assertErrorCode(t, response, "FORBIDDEN", "permission denied")
		for _, table := range []string{"audit_events", "audit_event_counters"} {
			if got := countRows(t, database,
				"SELECT count(*) FROM "+table+" WHERE event_name = ?",
				"simple_siem.auth.permission_denied"); got != 0 {
				t.Errorf("%s rows = %d after failed insert, want 0", table, got)
			}
		}
		logged := logs.String()
		if !strings.Contains(logged, "record permission denial failed") || !strings.Contains(logged, "failed-audit-request") {
			t.Errorf("failure log missing event or request id: %s", logged)
		}
		for _, secret := range []string{token, email, password} {
			if strings.Contains(logged, secret) {
				t.Errorf("failure log leaks %q: %s", secret, logged)
			}
		}
	})
}

func TestLoginLockoutAudit(t *testing.T) {
	const lockoutEventName = "simple_siem.auth.login_lockout"
	const clientIP = "198.51.100.7"

	t.Run("both windows return 429 and expose counted events", func(t *testing.T) {
		router, service, database, logs := newAPIRouter(t)
		_, adminToken := apiAdmin(t, router, service)
		for attempt := 0; attempt < 10; attempt++ {
			insertLoginFailure(
				t, database, authTestEmail,
				fmt.Sprintf("192.0.2.%d", attempt+10),
				time.Now().Add(-time.Minute),
			)
		}
		for attempt := 0; attempt < 30; attempt++ {
			insertLoginFailure(
				t, database, fmt.Sprintf("address-%d@example.com", attempt),
				clientIP, time.Now().Add(-time.Minute),
			)
		}
		attemptsBefore := countLoginAttempts(t, database)
		sessionsBefore := countRows(t, database, "SELECT count(*) FROM sessions")

		first := sendLoginAttempt(router, clientIP+":1234", "lockout-first")
		if first.Code != http.StatusTooManyRequests {
			t.Fatalf("first blocked login = %d, want 429: %s", first.Code, first.Body)
		}
		assertNoStore(t, first)
		assertLockoutResponse(t, first)
		second := sendLoginAttempt(router, clientIP+":1234", "lockout-second")
		if second.Code != http.StatusTooManyRequests {
			t.Fatalf("second blocked login = %d, want 429: %s", second.Code, second.Body)
		}
		assertNoStore(t, second)
		assertLockoutResponse(t, second)
		if got := countLoginAttempts(t, database); got != attemptsBefore {
			t.Errorf("login attempts = %d after blocked logins, want %d", got, attemptsBefore)
		}
		if got := countRows(t, database, "SELECT count(*) FROM sessions"); got != sessionsBefore {
			t.Errorf("sessions = %d after blocked logins, want %d", got, sessionsBefore)
		}

		response := get(router, "/api/v1/audit-events?eventName="+lockoutEventName, "", bearer(adminToken))
		if response.Code != http.StatusOK {
			t.Fatalf("GET audit events = %d, want 200: %s", response.Code, response.Body)
		}
		assertNoStore(t, response)
		var list auditListBody
		decodeJSON(t, response, &list)
		if len(list.Data) != 2 || list.Pagination.TotalItems != 2 {
			t.Fatalf("login lockout events = %d (total %d), want 2", len(list.Data), list.Pagination.TotalItems)
		}
		emailHash := hashedEmail(authTestEmail)
		for _, target := range []struct {
			targetType string
			targetID   string
		}{
			{"EMAIL_HASH", emailHash},
			{"IP", clientIP},
		} {
			event := findLoginLockoutEvent(t, list, target.targetType, target.targetID)
			assertLoginLockoutBody(t, event, target.targetType, target.targetID, clientIP, "lockout-first", 2)
			detail := get(router, "/api/v1/audit-events/"+event.ID, "", bearer(adminToken))
			if detail.Code != http.StatusOK {
				t.Fatalf("GET audit event = %d, want 200: %s", detail.Code, detail.Body)
			}
			var detailEvent auditBody
			decodeJSON(t, detail, &detailEvent)
			assertLoginLockoutBody(t, detailEvent, target.targetType, target.targetID, clientIP, "lockout-first", 2)
		}
		if body := response.Body.String(); strings.Contains(body, authTestEmail) ||
			strings.Contains(body, authTestPassword) {
			t.Errorf("lockout audit list leaks the raw email or password: %s", body)
		}
		if logged := logs.String(); strings.Contains(logged, authTestEmail) ||
			strings.Contains(logged, authTestPassword) {
			t.Errorf("lockout logs leak the raw email or password: %s", logged)
		}
	})

	t.Run("audit write failure keeps 429 without a blocked attempt", func(t *testing.T) {
		router, service, database, logs := newAPIRouter(t)
		_, _ = apiAdmin(t, router, service)
		for attempt := 0; attempt < 10; attempt++ {
			insertLoginFailure(
				t, database, authTestEmail,
				fmt.Sprintf("192.0.2.%d", attempt+10),
				time.Now().Add(-time.Minute),
			)
		}
		attemptsBefore := countLoginAttempts(t, database)
		sessionsBefore := countRows(t, database, "SELECT count(*) FROM sessions")
		if err := database.Exec(`
			CREATE FUNCTION reject_login_lockout_write() RETURNS trigger AS $$
			BEGIN
				IF NEW.event_name = 'simple_siem.auth.login_lockout' THEN
					RAISE EXCEPTION 'audit insert rejected';
				END IF;
				RETURN NEW;
			END
			$$ LANGUAGE plpgsql`).Error; err != nil {
			t.Fatalf("create login lockout rejection function: %v", err)
		}
		if err := database.Exec(`
			CREATE TRIGGER reject_login_lockout_audit BEFORE INSERT ON audit_events
			FOR EACH ROW EXECUTE FUNCTION reject_login_lockout_write()`).Error; err != nil {
			t.Fatalf("create login lockout rejection trigger: %v", err)
		}

		response := sendLoginAttempt(router, "192.0.2.50:1234", "failed-lockout-audit")
		if response.Code != http.StatusTooManyRequests {
			t.Fatalf("login with failed lockout audit = %d, want 429: %s", response.Code, response.Body)
		}
		assertNoStore(t, response)
		assertLockoutResponse(t, response)
		if got := countLoginAttempts(t, database); got != attemptsBefore {
			t.Errorf("login attempts = %d after failed audit, want %d", got, attemptsBefore)
		}
		if got := countRows(t, database, "SELECT count(*) FROM sessions"); got != sessionsBefore {
			t.Errorf("sessions = %d after failed audit, want %d", got, sessionsBefore)
		}
		for _, table := range []string{"audit_events", "audit_event_counters"} {
			if got := countRows(t, database,
				"SELECT count(*) FROM "+table+" WHERE event_name = ?", lockoutEventName); got != 0 {
				t.Errorf("%s rows = %d after failed audit, want 0", table, got)
			}
		}
		logged := logs.String()
		if !strings.Contains(logged, "record login lockout failed") ||
			!strings.Contains(logged, `"request_id":"failed-lockout-audit"`) {
			t.Errorf("failure log missing event or request id: %s", logged)
		}
		for _, secret := range []string{authTestEmail, authTestPassword} {
			if strings.Contains(logged, secret) {
				t.Errorf("failure log leaks %q: %s", secret, logged)
			}
		}
	})
}

func sendLoginAttempt(router http.Handler, remoteAddress, requestID string) *httptest.ResponseRecorder {
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, authTestEmail, authTestPassword)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	request.RemoteAddr = remoteAddress
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Request-Id", requestID)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func assertLockoutResponse(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	retryAfter, err := strconv.Atoi(response.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 {
		t.Errorf("Retry-After = %q, want a positive number of seconds (error %v)",
			response.Header().Get("Retry-After"), err)
	}
	if got := response.Header().Get("Set-Cookie"); got != "" {
		t.Errorf("blocked login Set-Cookie = %q, want none", got)
	}
	want := `{"error":{"code":"RATE_LIMITED","message":"too many failed logins"}}`
	if got := response.Body.String(); got != want {
		t.Errorf("body = %s, want %s", got, want)
	}
}

func insertLoginFailure(t *testing.T, db *gorm.DB, email, address string, createdAt time.Time) {
	t.Helper()
	err := db.Exec(
		"INSERT INTO login_attempts (email_hash, client_ip, succeeded, created_at) VALUES (decode(?, 'hex'), ?::inet, false, ?)",
		hashedEmail(email), address, createdAt,
	).Error
	if err != nil {
		t.Fatalf("insert failed login attempt: %v", err)
	}
}

func hashedEmail(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}

func findLoginLockoutEvent(t *testing.T, list auditListBody, targetType, targetID string) auditBody {
	t.Helper()
	var matches []auditBody
	for _, event := range list.Data {
		if event.TargetType == targetType && event.TargetID == targetID {
			matches = append(matches, event)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("lockout events for %s/%s = %d, want 1", targetType, targetID, len(matches))
	}
	return matches[0]
}

func assertLoginLockoutBody(t *testing.T, event auditBody, targetType, targetID, sourceIP, requestID string, count int64) {
	t.Helper()
	if event.EventName != "simple_siem.auth.login_lockout" || event.EventCategory != "AUTHENTICATION" ||
		event.EventOutcome != "DENIED" || event.ActorType != "ANONYMOUS" ||
		event.ActorID != nil || event.ActorSessionID != nil || event.Action != "login" {
		t.Errorf("lockout event = %q/%q/%q actor %q action %q, want lockout AUTHENTICATION/DENIED anonymous login",
			event.EventName, event.EventCategory, event.EventOutcome, event.ActorType, event.Action)
	}
	if event.TargetType != targetType || event.TargetID != targetID {
		t.Errorf("lockout target = %q/%q, want %s/%s", event.TargetType, event.TargetID, targetType, targetID)
	}
	if event.SourceIP == nil || *event.SourceIP != sourceIP || event.RequestID != requestID {
		t.Errorf("lockout source/request = %v/%q, want %s/%s", event.SourceIP, event.RequestID, sourceIP, requestID)
	}
	if got := auditBodyCount(t, event); got != count {
		t.Errorf("lockout count = %d, want %d", got, count)
	}
	if event.Changes["reason"] != "rate_limited" {
		t.Errorf("lockout reason = %v, want rate_limited", event.Changes["reason"])
	}
	if strings.Contains(strings.ToLower(event.TargetID), strings.ToLower(authTestEmail)) {
		t.Errorf("lockout target contains the raw email: %q", event.TargetID)
	}
}

func createAnalystSession(t *testing.T, router http.Handler, service *auth.Service, admin auth.Actor, email, password string) (auth.UserWithRoles, auth.Actor, string) {
	t.Helper()
	analyst := apiCreateUser(t, service, admin, email, "Denied Analyst", "ANALYST")
	apiActivateUser(t, service, admin, analyst.User.ID, password)
	token := loginTokenFor(t, router, email, password)
	actor, err := service.Authenticate(context.Background(), token)
	if err != nil {
		t.Fatalf("Authenticate analyst: %v", err)
	}
	return analyst, actor, token
}

func listPermissionDenials(t *testing.T, router http.Handler, token, actorID, targetID, action string) auditListBody {
	t.Helper()
	query := url.Values{}
	query.Set("eventName", "simple_siem.auth.permission_denied")
	query.Set("actorId", actorID)
	query.Set("targetId", targetID)
	query.Set("action", action)
	response := get(router, "/api/v1/audit-events?"+query.Encode(), "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET audit events = %d, want 200: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	var list auditListBody
	decodeJSON(t, response, &list)
	return list
}

func auditBodyCount(t *testing.T, event auditBody) int64 {
	t.Helper()
	value, ok := event.Changes["count"]
	if !ok {
		t.Fatalf("audit event changes have no count: %v", event.Changes)
	}
	count, ok := value.(float64)
	if !ok {
		t.Fatalf("audit event count has type %T, want a JSON number", value)
	}
	return int64(count)
}

func postgresMinute(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var minute string
	if err := db.Raw(
		`SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI')`,
	).Scan(&minute).Error; err != nil {
		t.Fatalf("read PostgreSQL UTC minute: %v", err)
	}
	return minute
}

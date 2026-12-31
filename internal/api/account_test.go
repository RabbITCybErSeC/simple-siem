package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/api"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

const accountTestNewPassword = "a whole new password"

type sessionBody struct {
	ID                string  `json:"id"`
	CreatedAt         string  `json:"createdAt"`
	LastUsedAt        string  `json:"lastUsedAt"`
	IdleExpiresAt     string  `json:"idleExpiresAt"`
	AbsoluteExpiresAt string  `json:"absoluteExpiresAt"`
	ClientIP          *string `json:"clientIp"`
	UserAgent         string  `json:"userAgent"`
	AuthProvider      string  `json:"authProvider"`
	Current           bool    `json:"current"`
}

type sessionListBody struct {
	Data []sessionBody `json:"data"`
}

func TestChangePassword(t *testing.T) {
	router, service, _, logs := newAPIRouter(t)
	createTestAdmin(t, service)
	currentToken := loginToken(t, router)
	otherToken := loginToken(t, router)

	response := sendJSONWithHeaders(router, http.MethodPost, "/api/v1/me/password", bearer(currentToken),
		fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, authTestPassword, accountTestNewPassword))
	if response.Code != http.StatusNoContent {
		t.Fatalf("POST /api/v1/me/password = %d, want 204: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)

	if response := get(router, "/api/v1/me", "", bearer(currentToken)); response.Code != http.StatusOK {
		t.Errorf("GET /api/v1/me with the current session = %d, want 200: %s", response.Code, response.Body)
	}
	if response := get(router, "/api/v1/me", "", bearer(otherToken)); response.Code != http.StatusUnauthorized {
		t.Errorf("GET /api/v1/me with the revoked session = %d, want 401: %s", response.Code, response.Body)
	}
	if response := login(router, authTestEmail, authTestPassword); response.Code != http.StatusUnauthorized {
		t.Errorf("Login with the old password = %d, want 401: %s", response.Code, response.Body)
	}
	if response := login(router, authTestEmail, accountTestNewPassword); response.Code != http.StatusOK {
		t.Errorf("Login with the new password = %d, want 200: %s", response.Code, response.Body)
	}

	logged := logs.String()
	for _, password := range []string{authTestPassword, accountTestNewPassword} {
		if strings.Contains(logged, password) {
			t.Errorf("logs contain the password %q: %s", password, logged)
		}
	}
}

func TestChangePasswordRejectsWrongCurrentPassword(t *testing.T) {
	const wrongPassword = "the wrong current password"
	router, service, _, logs := newAPIRouter(t)
	createTestAdmin(t, service)
	token := loginToken(t, router)

	response := sendJSONWithHeaders(router, http.MethodPost, "/api/v1/me/password", bearer(token),
		fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, wrongPassword, accountTestNewPassword))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/me/password with a wrong current password = %d, want 400: %s",
			response.Code, response.Body)
	}
	assertNoStore(t, response)
	want := `{"error":{"code":"VALIDATION_ERROR","message":"current password is incorrect"}}`
	if got := response.Body.String(); got != want {
		t.Errorf("body = %s, want %s", got, want)
	}
	if response := login(router, authTestEmail, authTestPassword); response.Code != http.StatusOK {
		t.Errorf("Login with the unchanged password = %d, want 200: %s", response.Code, response.Body)
	}

	logged := logs.String()
	for _, password := range []string{wrongPassword, accountTestNewPassword} {
		if strings.Contains(logged, password) {
			t.Errorf("logs contain the password %q: %s", password, logged)
		}
	}
}

func TestChangePasswordRateLimited(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	token := loginToken(t, router)

	hash := sha256.Sum256([]byte(authTestEmail))
	for attempt := 0; attempt < 10; attempt++ {
		err := database.Exec(
			"INSERT INTO login_attempts (email_hash, client_ip, succeeded, created_at) VALUES (decode(?, 'hex'), ?::inet, false, ?)",
			hex.EncodeToString(hash[:]), fmt.Sprintf("192.0.2.%d", attempt+10), time.Now().Add(-time.Minute),
		).Error
		if err != nil {
			t.Fatalf("insert failed login attempt: %v", err)
		}
	}

	response := sendJSONWithHeaders(router, http.MethodPost, "/api/v1/me/password", bearer(token),
		fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, authTestPassword, accountTestNewPassword))
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /api/v1/me/password over the limit = %d, want 429: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	retryAfter, err := strconv.Atoi(response.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 {
		t.Errorf("Retry-After = %q, want a positive number of seconds", response.Header().Get("Retry-After"))
	}
	assertErrorCode(t, response, "RATE_LIMITED", "too many failed attempts")
	if response := get(router, "/api/v1/me", "", bearer(token)); response.Code != http.StatusOK {
		t.Errorf("GET /api/v1/me after a rate-limited change = %d, want 200: %s", response.Code, response.Body)
	}
}

func TestChangePasswordRejectsShortNewPassword(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	token := loginToken(t, router)

	response := sendJSONWithHeaders(router, http.MethodPost, "/api/v1/me/password", bearer(token),
		fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, authTestPassword, strings.Repeat("a", 11)))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/me/password with an 11-character password = %d, want 400: %s",
			response.Code, response.Body)
	}
	assertNoStore(t, response)
	want := `{"error":{"code":"VALIDATION_ERROR","message":"` + auth.ErrPasswordLength.Error() + `"}}`
	if got := response.Body.String(); got != want {
		t.Errorf("body = %s, want %s", got, want)
	}
	if response := login(router, authTestEmail, authTestPassword); response.Code != http.StatusOK {
		t.Errorf("Login after a short new password = %d, want 200: %s", response.Code, response.Body)
	}
}

func TestChangePasswordRejectsMalformedBodies(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	token := loginToken(t, router)

	tests := []struct {
		name string
		body string
	}{
		{"empty body", ""},
		{"empty object", `{}`},
		{"missing new password", `{"currentPassword":"current horse battery"}`},
		{"missing current password", `{"newPassword":"another horse battery"}`},
		{"wrong field type", `{"currentPassword":1,"newPassword":"another horse battery"}`},
		{"unknown field", `{"currentPassword":"x","newPassword":"another horse battery","extra":1}`},
		{"not json", `not json`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := sendJSONWithHeaders(
				router, http.MethodPost, "/api/v1/me/password", bearer(token), test.body,
			)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("POST /api/v1/me/password with %s = %d, want 400: %s",
					test.name, response.Code, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, "VALIDATION_ERROR", "invalid request body")
		})
	}
}

func TestChangePasswordRejectsDisabledUserWithCookie(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	user := createTestAdmin(t, service)
	cookie := responseCookie(t, browserLogin(router, authTestOrigin))
	attemptsBefore := countLoginAttempts(t, database)
	eventsBefore := countAuditEvents(t, database)

	userLocked := make(chan struct{})
	releaseUser := make(chan struct{})
	lockResult := make(chan error, 1)
	go func() {
		lockResult <- database.WithContext(context.Background()).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec(
				"SELECT id FROM users WHERE id = ? FOR NO KEY UPDATE", user.ID,
			).Error; err != nil {
				return err
			}
			if err := tx.Exec(
				"UPDATE users SET status = 'DISABLED' WHERE id = ?", user.ID,
			).Error; err != nil {
				return err
			}
			close(userLocked)
			<-releaseUser
			return nil
		})
	}()
	<-userLocked

	responses := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		responses <- sendJSONWithHeaders(router, http.MethodPost, "/api/v1/me/password", map[string]string{
			"Cookie":          cookieHeader(cookie),
			testBrowserHeader: testBrowserHeaderValue,
			"Origin":          authTestOrigin,
		}, fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, authTestPassword, accountTestNewPassword))
	}()
	waitForAPILockWait(t, database, 1)
	close(releaseUser)
	if err := <-lockResult; err != nil {
		t.Fatalf("release the user lock: %v", err)
	}

	response := <-responses
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("password change for a user disabled during the change = %d, want 401: %s",
			response.Code, response.Body)
	}
	assertNoStore(t, response)
	if got := response.Body.String(); got != authenticationRequiredBody {
		t.Errorf("body = %s, want %s", got, authenticationRequiredBody)
	}
	if got := response.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", got)
	}
	cleared := responseCookie(t, response)
	if cleared.MaxAge >= 0 {
		t.Errorf("clearing cookie MaxAge = %d, want negative", cleared.MaxAge)
	}
	if got := countLoginAttempts(t, database); got != attemptsBefore {
		t.Errorf("login attempts = %d after the rejection, want %d", got, attemptsBefore)
	}
	if got := countAuditEvents(t, database); got != eventsBefore {
		t.Errorf("audit events = %d after the rejection, want %d", got, eventsBefore)
	}
}

func TestListSessions(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	firstToken := loginWithUserAgent(t, router, authTestEmail, authTestPassword, "device-one")
	secondToken := loginWithUserAgent(t, router, authTestEmail, authTestPassword, "device-two")
	thirdToken := loginWithUserAgent(t, router, authTestEmail, authTestPassword, "device-three")

	headers := bearer(firstToken)
	listed, _ := listOwnSessions(t, router, headers)
	if len(listed.Data) != 3 {
		t.Fatalf("GET /api/v1/me/sessions returned %d sessions, want 3", len(listed.Data))
	}
	currentID := currentSessionID(t, listed)
	others := make([]string, 0, 2)
	for _, session := range listed.Data {
		if !session.Current {
			others = append(others, session.ID)
		}
	}
	if len(others) != 2 {
		t.Fatalf("non-current sessions = %v, want 2", others)
	}

	if err := database.Exec(
		"UPDATE sessions SET created_at = now() - interval '3 minutes' WHERE id = ?", currentID,
	).Error; err != nil {
		t.Fatalf("age the current session: %v", err)
	}
	if err := database.Exec(
		"UPDATE sessions SET created_at = now() - interval '2 minutes' WHERE id = ?", others[0],
	).Error; err != nil {
		t.Fatalf("age the newer other session: %v", err)
	}
	if err := database.Exec(`
		UPDATE sessions
		SET created_at = now() - interval '1 minute', idle_expires_at = now() - interval '1 minute'
		WHERE id = ?`, others[1]).Error; err != nil {
		t.Fatalf("expire the older other session: %v", err)
	}

	listed, response := listOwnSessions(t, router, headers)
	if len(listed.Data) != 2 {
		t.Fatalf("GET /api/v1/me/sessions returned %d sessions, want the 2 live ones", len(listed.Data))
	}
	if listed.Data[0].ID != others[0] || listed.Data[1].ID != currentID {
		t.Errorf("session order = %q, %q, want the newer session first", listed.Data[0].ID, listed.Data[1].ID)
	}
	if listed.Data[0].Current || !listed.Data[1].Current {
		t.Errorf("current flags = %v, %v, want false, true", listed.Data[0].Current, listed.Data[1].Current)
	}

	userAgents := map[string]bool{}
	for _, session := range listed.Data {
		for _, value := range []string{
			session.CreatedAt, session.LastUsedAt, session.IdleExpiresAt, session.AbsoluteExpiresAt,
		} {
			if _, err := time.Parse(time.RFC3339, value); err != nil {
				t.Errorf("timestamp %q is not RFC 3339: %v", value, err)
			}
			if !strings.HasSuffix(value, "Z") {
				t.Errorf("timestamp %q is not UTC", value)
			}
		}
		if session.ID == "" {
			t.Error("session has no id")
		}
		if session.ClientIP == nil || *session.ClientIP != "192.0.2.1" {
			t.Errorf("clientIp = %v, want 192.0.2.1", session.ClientIP)
		}
		if session.AuthProvider != auth.ProviderLocal {
			t.Errorf("authProvider = %q, want %q", session.AuthProvider, auth.ProviderLocal)
		}
		if session.UserAgent == "" {
			t.Error("session has no user agent")
		}
		userAgents[session.UserAgent] = true
	}
	if len(userAgents) != 2 {
		t.Errorf("session user agents = %v, want two distinct devices", userAgents)
	}
	knownAgents := map[string]bool{"device-one": true, "device-two": true, "device-three": true}
	for agent := range userAgents {
		if !knownAgents[agent] {
			t.Errorf("session user agent = %q, want one of the login devices", agent)
		}
	}

	raw := response.Body.String()
	if !strings.Contains(raw, `"data":[`) {
		t.Errorf("sessions response data is not a JSON array: %s", raw)
	}
	for _, token := range []string{firstToken, secondToken, thirdToken} {
		if strings.Contains(raw, token) {
			t.Errorf("sessions response contains the token %q: %s", token, raw)
		}
	}
}

func TestRevokeSession(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	firstToken := loginToken(t, router)
	secondToken := loginToken(t, router)
	listed, _ := listOwnSessions(t, router, bearer(firstToken))
	otherID := otherSessionID(t, listed)

	response := revokeOwnSession(router, bearer(firstToken), otherID)
	if response.Code != http.StatusNoContent {
		t.Fatalf("POST /api/v1/me/sessions/:id/revoke = %d, want 204: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	if response := get(router, "/api/v1/me", "", bearer(secondToken)); response.Code != http.StatusUnauthorized {
		t.Errorf("GET /api/v1/me with the revoked session = %d, want 401: %s", response.Code, response.Body)
	}
	if response := get(router, "/api/v1/me", "", bearer(firstToken)); response.Code != http.StatusOK {
		t.Errorf("GET /api/v1/me with the current session = %d, want 200: %s", response.Code, response.Body)
	}
}

func TestRevokeSessionNormalizesPathUUID(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	firstToken := loginToken(t, router)
	// A second login gives the first session another one to revoke.
	loginToken(t, router)
	listed, _ := listOwnSessions(t, router, bearer(firstToken))
	otherID := otherSessionID(t, listed)

	response := revokeOwnSession(router, bearer(firstToken), strings.ToUpper(otherID))
	if response.Code != http.StatusNoContent {
		t.Fatalf("revoke with an upper-case path id = %d, want 204: %s", response.Code, response.Body)
	}

	var targetID string
	err := database.Raw(`
		SELECT target_id FROM audit_events
		WHERE event_name = 'simple_siem.auth.session_revoked'`).Scan(&targetID).Error
	if err != nil {
		t.Fatalf("read the revoke audit event: %v", err)
	}
	if targetID != otherID {
		t.Errorf("revoke audit target = %q, want the canonical %q", targetID, otherID)
	}
}

func TestRevokeSessionNotFound(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	token := loginToken(t, router)

	const otherPassword = "other correct horse"
	if _, err := service.CreateAdmin(
		context.Background(), "other@example.com", "Other User", otherPassword,
	); err != nil {
		t.Fatalf("CreateAdmin for the other user: %v", err)
	}
	otherToken := loginTokenFor(t, router, "other@example.com", otherPassword)
	otherListed, _ := listOwnSessions(t, router, bearer(otherToken))
	foreignID := otherListed.Data[0].ID

	tests := []struct {
		name      string
		sessionID string
	}{
		{"another user's session", foreignID},
		{"missing session", newTestUUID()},
		{"malformed id", "not-a-uuid"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := revokeOwnSession(router, bearer(token), test.sessionID)
			if response.Code != http.StatusNotFound {
				t.Fatalf("revoke %s = %d, want 404: %s", test.name, response.Code, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, "NOT_FOUND", "session not found")
		})
	}

	if response := get(router, "/api/v1/me", "", bearer(otherToken)); response.Code != http.StatusOK {
		t.Errorf("GET /api/v1/me for the other user = %d, want 200: %s", response.Code, response.Body)
	}
}

func TestRevokeCurrentBrowserSession(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	cookie := responseCookie(t, browserLogin(router, authTestOrigin))
	cookieHeaders := map[string]string{"Cookie": cookieHeader(cookie)}
	listed, _ := listOwnSessions(t, router, cookieHeaders)
	currentID := currentSessionID(t, listed)

	headers := map[string]string{
		"Cookie":          cookieHeader(cookie),
		testBrowserHeader: testBrowserHeaderValue,
		"Origin":          authTestOrigin,
	}
	response := revokeOwnSession(router, headers, currentID)
	if response.Code != http.StatusNoContent {
		t.Fatalf("revoke the current browser session = %d, want 204: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	cleared := responseCookie(t, response)
	if cleared.MaxAge >= 0 {
		t.Errorf("clearing cookie MaxAge = %d, want negative", cleared.MaxAge)
	}
	if response := get(router, "/api/v1/me", "", cookieHeaders); response.Code != http.StatusUnauthorized {
		t.Errorf("GET /api/v1/me with the old cookie = %d, want 401: %s", response.Code, response.Body)
	}
}

func loginWithUserAgent(t *testing.T, router http.Handler, email, password, userAgent string) string {
	t.Helper()
	response := sendJSONWithHeaders(router, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"User-Agent": userAgent,
	}, fmt.Sprintf(`{"email":%q,"password":%q}`, email, password))
	if response.Code != http.StatusOK {
		t.Fatalf("Login(%q) with user agent %q = %d: %s", email, userAgent, response.Code, response.Body)
	}
	var body struct {
		SessionToken string `json:"sessionToken"`
	}
	decodeJSON(t, response, &body)
	return body.SessionToken
}

func listOwnSessions(t *testing.T, router http.Handler, headers map[string]string) (sessionListBody, *httptest.ResponseRecorder) {
	t.Helper()
	response := get(router, "/api/v1/me/sessions", "", headers)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me/sessions = %d, want 200: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	var body sessionListBody
	decodeJSON(t, response, &body)
	return body, response
}

func currentSessionID(t *testing.T, listed sessionListBody) string {
	t.Helper()
	current := ""
	for _, session := range listed.Data {
		if !session.Current {
			continue
		}
		if current != "" {
			t.Fatalf("more than one session is marked current: %+v", listed.Data)
		}
		current = session.ID
	}
	if current == "" {
		t.Fatalf("no session is marked current: %+v", listed.Data)
	}
	return current
}

func otherSessionID(t *testing.T, listed sessionListBody) string {
	t.Helper()
	for _, session := range listed.Data {
		if !session.Current {
			return session.ID
		}
	}
	t.Fatalf("no non-current session in %+v", listed.Data)
	return ""
}

func revokeOwnSession(router http.Handler, headers map[string]string, sessionID string) *httptest.ResponseRecorder {
	return sendJSONWithHeaders(
		router, http.MethodPost, "/api/v1/me/sessions/"+sessionID+"/revoke", headers, "",
	)
}

func waitForAPILockWait(t *testing.T, database *gorm.DB, want int64) {
	t.Helper()
	var waiting int64
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		err := database.Raw(`
			SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting).Error
		if err != nil {
			t.Fatalf("read postgres activity: %v", err)
		}
		if waiting >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d sessions waited on a lock, want %d", waiting, want)
}

type meBody struct {
	ID              string   `json:"id"`
	Email           string   `json:"email"`
	DisplayName     string   `json:"displayName"`
	Status          string   `json:"status"`
	OnCall          bool     `json:"onCall"`
	Roles           []string `json:"roles"`
	Permissions     []string `json:"permissions"`
	CreatedAt       string   `json:"createdAt"`
	UpdatedAt       string   `json:"updatedAt"`
	Version         int      `json:"version"`
	AvatarUpdatedAt *string  `json:"avatarUpdatedAt"`
}

func TestUpdateProfileEndpoint(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	user := createTestAdmin(t, service)
	other, err := service.CreateAdmin(context.Background(), "other@example.com", "Other User", authTestPassword)
	if err != nil {
		t.Fatalf("CreateAdmin other: %v", err)
	}
	token := loginToken(t, router)

	response := sendJSONWithHeaders(router, http.MethodPatch, "/api/v1/me", bearer(token),
		fmt.Sprintf(`{"displayName":"  Alice Example  ","version":%d}`, user.Version))
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/me = %d, want 200: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	if !strings.Contains(response.Body.String(), `"avatarUpdatedAt":null`) {
		t.Errorf("PATCH /api/v1/me body = %s, want avatarUpdatedAt null", response.Body)
	}
	var body meBody
	decodeJSON(t, response, &body)
	if body.ID != user.ID || body.Email != authTestEmail || body.DisplayName != "Alice Example" {
		t.Errorf("PATCH /api/v1/me body = %+v, want the updated signed-in user", body)
	}
	if body.Version != user.Version+1 || body.Status != auth.StatusActive {
		t.Errorf("PATCH /api/v1/me version/status = %d/%q, want %d/%s",
			body.Version, body.Status, user.Version+1, auth.StatusActive)
	}
	if !slices.Contains(body.Permissions, "user:read") {
		t.Errorf("PATCH /api/v1/me permissions = %v, want ADMIN permissions", body.Permissions)
	}

	meResponse := get(router, "/api/v1/me", "", bearer(token))
	if meResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me = %d, want 200: %s", meResponse.Code, meResponse.Body)
	}
	var current meBody
	decodeJSON(t, meResponse, &current)
	if current.DisplayName != "Alice Example" || current.Version != user.Version+1 {
		t.Errorf("GET /api/v1/me after update = %+v, want the new name and version", current)
	}
	if !slices.Contains(current.Permissions, "user:read") {
		t.Errorf("GET /api/v1/me permissions = %v, want ADMIN permissions", current.Permissions)
	}
	if !strings.Contains(meResponse.Body.String(), `"avatarUpdatedAt":null`) {
		t.Errorf("GET /api/v1/me body = %s, want avatarUpdatedAt null", meResponse.Body)
	}

	var otherStored auth.User
	if err := database.Where("id = ?", other.ID).First(&otherStored).Error; err != nil {
		t.Fatalf("read other user: %v", err)
	}
	if otherStored.DisplayName != "Other User" || otherStored.Version != other.Version {
		t.Errorf("other user changed by profile update: %+v", otherStored)
	}

	var auditCount int64
	if err := database.Raw(
		"SELECT count(*) FROM audit_events WHERE event_name = 'simple_siem.user.updated' AND target_id = ? AND action = 'update_profile'",
		user.ID,
	).Scan(&auditCount).Error; err != nil {
		t.Fatalf("count profile audit: %v", err)
	}
	if auditCount != 1 {
		t.Errorf("profile update audit events = %d, want 1", auditCount)
	}
}

func TestUpdateProfileRejectsInvalidBodiesAndStaleVersion(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	user := createTestAdmin(t, service)
	token := loginToken(t, router)
	eventsBefore := countAuditEvents(t, database)

	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantCode   string
		wantText   string
	}{
		{"empty body", "", http.StatusBadRequest, "VALIDATION_ERROR", "invalid request body"},
		{"missing display name", fmt.Sprintf(`{"version":%d}`, user.Version), http.StatusBadRequest, "VALIDATION_ERROR", "invalid displayName"},
		{"missing version", `{"displayName":"Alice Example"}`, http.StatusBadRequest, "VALIDATION_ERROR", "invalid version"},
		{"zero version", `{"displayName":"Alice Example","version":0}`, http.StatusBadRequest, "VALIDATION_ERROR", "invalid version"},
		{"unknown email field", fmt.Sprintf(`{"displayName":"Alice Example","version":%d,"email":"new@example.com"}`, user.Version), http.StatusBadRequest, "VALIDATION_ERROR", "invalid request body"},
		{"blank display name", fmt.Sprintf(`{"displayName":"   ","version":%d}`, user.Version), http.StatusBadRequest, "VALIDATION_ERROR", "display name"},
		{"control character", fmt.Sprintf(`{"displayName":"Ali\tce","version":%d}`, user.Version), http.StatusBadRequest, "VALIDATION_ERROR", "display name"},
		{"stale version", fmt.Sprintf(`{"displayName":"Alice Example","version":%d}`, user.Version+1), http.StatusConflict, "VERSION_CONFLICT", auth.ErrVersionConflict.Error()},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			response := sendJSONWithHeaders(router, http.MethodPatch, "/api/v1/me", bearer(token), testCase.body)
			if response.Code != testCase.wantStatus {
				t.Fatalf("PATCH /api/v1/me with %s = %d, want %d: %s",
					testCase.name, response.Code, testCase.wantStatus, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, testCase.wantCode, testCase.wantText)
		})
	}
	if got := countAuditEvents(t, database); got != eventsBefore {
		t.Errorf("audit events = %d after rejected profile updates, want %d", got, eventsBefore)
	}
	stored := get(router, "/api/v1/me", "", bearer(token))
	var me meBody
	decodeJSON(t, stored, &me)
	if me.DisplayName != "Admin User" || me.Version != user.Version {
		t.Errorf("profile changed after rejected updates: %+v", me)
	}
}

func TestAvatarEndpointsRoundTripAndIsolation(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	alice := createTestAdmin(t, service)
	if _, err := service.CreateAdmin(context.Background(), "other@example.com", "Other User", authTestPassword); err != nil {
		t.Fatalf("CreateAdmin other: %v", err)
	}
	aliceToken := loginToken(t, router)
	bobToken := loginTokenFor(t, router, "other@example.com", authTestPassword)

	alicePNG := apiTestPNG(t, 8, 4)
	response := sendJSONWithHeaders(router, http.MethodPut, "/api/v1/me/avatar", bearer(aliceToken),
		fmt.Sprintf(`{"image":%q}`, base64.StdEncoding.EncodeToString(alicePNG)))
	if response.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/me/avatar = %d, want 200: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	var updated meBody
	decodeJSON(t, response, &updated)
	if updated.ID != alice.ID || updated.AvatarUpdatedAt == nil {
		t.Fatalf("PUT /api/v1/me/avatar body = %+v, want the signed-in user with avatarUpdatedAt", updated)
	}
	if !slices.Contains(updated.Permissions, "user:read") {
		t.Errorf("PUT /api/v1/me/avatar permissions = %v, want ADMIN permissions", updated.Permissions)
	}

	avatarResponse := get(router, "/api/v1/me/avatar", "", bearer(aliceToken))
	if avatarResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me/avatar = %d, want 200: %s", avatarResponse.Code, avatarResponse.Body)
	}
	assertNoStore(t, avatarResponse)
	if got := avatarResponse.Header().Get("Content-Type"); got != "image/png" {
		t.Errorf("avatar Content-Type = %q, want image/png", got)
	}
	if got := avatarResponse.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("avatar X-Content-Type-Options = %q, want nosniff", got)
	}
	decoded, format, err := image.Decode(bytes.NewReader(avatarResponse.Body.Bytes()))
	if err != nil || format != "png" {
		t.Fatalf("avatar body decode = %q, %v; want PNG", format, err)
	}
	if decoded.Bounds().Dx() != 8 || decoded.Bounds().Dy() != 4 {
		t.Errorf("avatar bounds = %v, want 8x4", decoded.Bounds())
	}

	meResponse := get(router, "/api/v1/me", "", bearer(aliceToken))
	var aliceMe meBody
	decodeJSON(t, meResponse, &aliceMe)
	if aliceMe.AvatarUpdatedAt == nil || *aliceMe.AvatarUpdatedAt != *updated.AvatarUpdatedAt {
		t.Errorf("GET /api/v1/me avatarUpdatedAt = %v, want %q", aliceMe.AvatarUpdatedAt, *updated.AvatarUpdatedAt)
	}
	if !slices.Contains(aliceMe.Permissions, "user:read") {
		t.Errorf("GET /api/v1/me permissions = %v, want ADMIN permissions", aliceMe.Permissions)
	}

	if response := get(router, "/api/v1/me/avatar", "", bearer(bobToken)); response.Code != http.StatusNotFound {
		t.Fatalf("Bob GET /api/v1/me/avatar = %d, want 404: %s", response.Code, response.Body)
	}
	bobMeResponse := get(router, "/api/v1/me", "", bearer(bobToken))
	if !strings.Contains(bobMeResponse.Body.String(), `"avatarUpdatedAt":null`) {
		t.Errorf("Bob GET /api/v1/me = %s, want no avatar", bobMeResponse.Body)
	}

	bobResponse := sendJSONWithHeaders(router, http.MethodPut, "/api/v1/me/avatar", bearer(bobToken),
		fmt.Sprintf(`{"image":%q}`, base64.StdEncoding.EncodeToString(apiTestPNG(t, 12, 6))))
	if bobResponse.Code != http.StatusOK {
		t.Fatalf("Bob PUT /api/v1/me/avatar = %d, want 200: %s", bobResponse.Code, bobResponse.Body)
	}
	aliceAgain := get(router, "/api/v1/me/avatar", "", bearer(aliceToken))
	decoded, _, err = image.Decode(bytes.NewReader(aliceAgain.Body.Bytes()))
	if err != nil || decoded.Bounds().Dx() != 8 || decoded.Bounds().Dy() != 4 {
		t.Errorf("Alice avatar after Bob upload = %v, %v; want unchanged 8x4", decoded, err)
	}

	remove := sendJSONWithHeaders(router, http.MethodDelete, "/api/v1/me/avatar", bearer(aliceToken), "")
	if remove.Code != http.StatusNoContent {
		t.Fatalf("DELETE /api/v1/me/avatar = %d, want 204: %s", remove.Code, remove.Body)
	}
	assertNoStore(t, remove)
	if response := get(router, "/api/v1/me/avatar", "", bearer(aliceToken)); response.Code != http.StatusNotFound {
		t.Errorf("Alice GET /api/v1/me/avatar after removal = %d, want 404", response.Code)
	}
	aliceMeAfter := get(router, "/api/v1/me", "", bearer(aliceToken))
	if !strings.Contains(aliceMeAfter.Body.String(), `"avatarUpdatedAt":null`) {
		t.Errorf("Alice GET /api/v1/me after removal = %s, want null avatarUpdatedAt", aliceMeAfter.Body)
	}
	var afterRemoval meBody
	decodeJSON(t, aliceMeAfter, &afterRemoval)
	if !slices.Contains(afterRemoval.Permissions, "user:read") {
		t.Errorf("Alice GET /api/v1/me after removal permissions = %v, want ADMIN permissions", afterRemoval.Permissions)
	}
	if response := get(router, "/api/v1/me/avatar", "", bearer(bobToken)); response.Code != http.StatusOK {
		t.Errorf("Bob GET /api/v1/me/avatar after Alice removal = %d, want 200", response.Code)
	}
}

func TestAvatarRejectsInvalidRequestsAndPreservesExisting(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	createTestAdmin(t, service)
	token := loginToken(t, router)

	valid := apiTestPNG(t, 4, 4)
	upload := sendJSONWithHeaders(router, http.MethodPut, "/api/v1/me/avatar", bearer(token),
		fmt.Sprintf(`{"image":%q}`, base64.StdEncoding.EncodeToString(valid)))
	if upload.Code != http.StatusOK {
		t.Fatalf("initial PUT /api/v1/me/avatar = %d, want 200: %s", upload.Code, upload.Body)
	}
	beforeResponse := get(router, "/api/v1/me/avatar", "", bearer(token))
	if beforeResponse.Code != http.StatusOK {
		t.Fatalf("initial GET /api/v1/me/avatar = %d, want 200", beforeResponse.Code)
	}
	eventsBefore := countAuditEvents(t, database)

	oversized := base64.StdEncoding.EncodeToString(make([]byte, auth.MaxAvatarImageBytes+1))
	svg := base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`))
	tests := []struct {
		name     string
		body     string
		wantText string
	}{
		{"empty body", "", "invalid request body"},
		{"missing image", `{}`, "invalid image"},
		{"unknown field", `{"image":"eA==","url":"https://example.test/a.png"}`, "invalid request body"},
		{"not base64", `{"image":"!!!"}`, "image could not be decoded"},
		{"empty image", `{"image":""}`, "invalid image"},
		{"svg", fmt.Sprintf(`{"image":%q}`, svg), "PNG, JPEG, or GIF"},
		{"oversized bytes", fmt.Sprintf(`{"image":%q}`, oversized), "1 MB or smaller"},
		{"body too large", `{"image":"` + strings.Repeat("A", maxTestAvatarBody+1) + `"}`, "invalid request body"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			response := sendJSONWithHeaders(router, http.MethodPut, "/api/v1/me/avatar", bearer(token), testCase.body)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("PUT /api/v1/me/avatar with %s = %d, want 400: %s",
					testCase.name, response.Code, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, "VALIDATION_ERROR", testCase.wantText)
		})
	}

	if got := countAuditEvents(t, database); got != eventsBefore {
		t.Errorf("audit events = %d after rejected avatar uploads, want %d", got, eventsBefore)
	}
	afterResponse := get(router, "/api/v1/me/avatar", "", bearer(token))
	if afterResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me/avatar after rejected uploads = %d, want 200", afterResponse.Code)
	}
	if !bytes.Equal(afterResponse.Body.Bytes(), beforeResponse.Body.Bytes()) {
		t.Error("rejected uploads changed the existing avatar")
	}

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		response := sendJSONWithHeaders(router, method, "/api/v1/me/avatar", nil, "")
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s /api/v1/me/avatar without a session = %d, want 401: %s",
				method, response.Code, response.Body)
		}
	}
}

const maxTestAvatarBody = 2 << 20

func apiTestPNG(t *testing.T, width, height int) []byte {
	t.Helper()
	picture := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			picture.SetRGBA(x, y, color.RGBA{R: uint8(x * 20), G: uint8(y * 30), B: 120, A: 255})
		}
	}
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, picture); err != nil {
		t.Fatalf("encode test PNG: %v", err)
	}
	return buffer.Bytes()
}

type loginHistoryBody struct {
	Data []struct {
		ID        string  `json:"id"`
		CreatedAt string  `json:"createdAt"`
		Outcome   string  `json:"outcome"`
		ClientIP  *string `json:"clientIp"`
		UserAgent *string `json:"userAgent"`
	} `json:"data"`
	Pagination struct {
		Page       int   `json:"page"`
		PageSize   int   `json:"pageSize"`
		TotalItems int64 `json:"totalItems"`
		TotalPages int   `json:"totalPages"`
	} `json:"pagination"`
}

func TestLoginHistoryEndpointAttributesTrustedIPAndLegacyGaps(t *testing.T) {
	router, service, database := newProxiedAccountRouter(t)
	admin := createTestAdmin(t, service)
	adminToken := loginTokenWithRequest(t, router, authTestEmail, authTestPassword,
		"192.0.2.10:4444", map[string]string{
			"User-Agent":      "Admin\tAgent",
			"X-Forwarded-For": "203.0.113.50",
		})

	adminActor, err := service.Authenticate(context.Background(), adminToken)
	if err != nil {
		t.Fatalf("Authenticate admin: %v", err)
	}
	const analystEmail = "settings-analyst@example.com"
	created, err := service.CreateUser(
		context.Background(), adminActor, auth.ClientInfo{IP: net.ParseIP("192.0.2.10")},
		auth.CreateUserRequest{
			Email:       analystEmail,
			DisplayName: "Settings Analyst",
			Roles:       []string{"ANALYST"},
		},
	)
	if err != nil {
		t.Fatalf("CreateUser analyst: %v", err)
	}
	resetToken, _, err := service.CreateResetToken(
		context.Background(), adminActor, auth.ClientInfo{IP: net.ParseIP("192.0.2.10")}, created.User.ID,
	)
	if err != nil {
		t.Fatalf("CreateResetToken: %v", err)
	}
	if err := service.UseResetToken(
		context.Background(), resetToken, authTestPassword, auth.ClientInfo{IP: net.ParseIP("192.0.2.10")},
	); err != nil {
		t.Fatalf("UseResetToken: %v", err)
	}
	analystToken := loginTokenWithRequest(t, router, analystEmail, authTestPassword,
		"192.0.2.11:4444", map[string]string{
			"User-Agent":      "Analyst Agent",
			"X-Forwarded-For": "203.0.113.60",
		})

	// A known-target failure, an anonymous failure, and a successful analyst
	// login must not leak into each other's history.
	failed := attemptLogin(router, authTestEmail, "wrong password", "192.0.2.10:4444", map[string]string{
		"User-Agent":      "Bad\tAgent",
		"X-Forwarded-For": "203.0.113.51",
	})
	if failed.Code != http.StatusUnauthorized {
		t.Fatalf("failed login = %d, want 401", failed.Code)
	}
	if response := attemptLogin(router, "nobody@example.com", "wrong password", "192.0.2.10:4444",
		map[string]string{"User-Agent": "Unknown Agent", "X-Forwarded-For": "203.0.113.52"}); response.Code != http.StatusUnauthorized {
		t.Fatalf("unknown failed login = %d, want 401", response.Code)
	}

	insertLegacyLoginAudit(t, database, admin.ID, "SUCCESS", nil, `{"provider":"local"}`, time.Now().Add(-48*time.Hour))
	insertLegacyLoginAudit(t, database, admin.ID, "FAILED", "198.51.100.77",
		`{"reason":"invalid_credentials","userAgent":"Legacy\tAgent"}`, time.Now().Add(-72*time.Hour))
	insertLegacyLoginAudit(t, database, "unknown", "FAILED", "203.0.113.90",
		`{"reason":"invalid_credentials"}`, time.Now().Add(-96*time.Hour))

	response := get(router, "/api/v1/me/login-history?page=1&pageSize=2", "", bearer(adminToken))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me/login-history = %d, want 200: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	var firstPage loginHistoryBody
	decodeJSON(t, response, &firstPage)
	if firstPage.Pagination.Page != 1 || firstPage.Pagination.PageSize != 2 ||
		firstPage.Pagination.TotalItems != 4 || firstPage.Pagination.TotalPages != 2 {
		t.Errorf("page 1 pagination = %+v, want page 1 size 2 total 4 pages 2", firstPage.Pagination)
	}
	if len(firstPage.Data) != 2 {
		t.Fatalf("page 1 has %d entries, want 2", len(firstPage.Data))
	}
	newest := firstPage.Data[0]
	if newest.Outcome != "FAILED" || newest.ClientIP == nil || *newest.ClientIP != "203.0.113.51" ||
		newest.UserAgent == nil || *newest.UserAgent != "BadAgent" {
		t.Errorf("newest entry = %+v, want trusted-proxy failure with sanitized user agent", newest)
	}
	if _, err := time.Parse(time.RFC3339, newest.CreatedAt); err != nil || !strings.HasSuffix(newest.CreatedAt, "Z") {
		t.Errorf("newest createdAt = %q, want UTC RFC3339", newest.CreatedAt)
	}
	second := firstPage.Data[1]
	if second.Outcome != "SUCCESS" || second.ClientIP == nil || *second.ClientIP != "203.0.113.50" ||
		second.UserAgent == nil || *second.UserAgent != "AdminAgent" {
		t.Errorf("second entry = %+v, want trusted-proxy success with sanitized user agent", second)
	}

	var entryKeys []string
	if err := json.Unmarshal(response.Body.Bytes(), &map[string]any{}); err != nil {
		t.Fatalf("decode login history object: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode login history: %v", err)
	}
	for _, item := range raw["data"].([]any) {
		for key := range item.(map[string]any) {
			entryKeys = append(entryKeys, key)
		}
		if item.(map[string]any)["email"] != nil || item.(map[string]any)["changes"] != nil ||
			item.(map[string]any)["targetId"] != nil {
			t.Errorf("entry exposes non-allowlisted fields: %v", item)
		}
	}
	allowedKeys := map[string]bool{"id": true, "createdAt": true, "outcome": true, "clientIp": true, "userAgent": true}
	for _, key := range entryKeys {
		if !allowedKeys[key] {
			t.Errorf("entry has unexpected key %q", key)
		}
	}
	if strings.Contains(response.Body.String(), authTestEmail) || strings.Contains(response.Body.String(), "wrong password") {
		t.Errorf("login history response contains private data: %s", response.Body)
	}

	pageTwo := get(router, "/api/v1/me/login-history?page=2&pageSize=2", "", bearer(adminToken))
	if pageTwo.Code != http.StatusOK {
		t.Fatalf("GET page 2 = %d, want 200: %s", pageTwo.Code, pageTwo.Body)
	}
	if !strings.Contains(pageTwo.Body.String(), `"clientIp":null`) ||
		!strings.Contains(pageTwo.Body.String(), `"userAgent":null`) {
		t.Errorf("legacy page 2 = %s, want explicit null clientIp and userAgent", pageTwo.Body)
	}
	var secondPage loginHistoryBody
	decodeJSON(t, pageTwo, &secondPage)
	if len(secondPage.Data) != 2 {
		t.Fatalf("page 2 has %d entries, want 2", len(secondPage.Data))
	}
	if secondPage.Data[0].Outcome != "SUCCESS" || secondPage.Data[0].ClientIP != nil || secondPage.Data[0].UserAgent != nil {
		t.Errorf("legacy success = %+v, want nil IP and user agent", secondPage.Data[0])
	}
	if secondPage.Data[1].Outcome != "FAILED" || secondPage.Data[1].ClientIP == nil ||
		*secondPage.Data[1].ClientIP != "198.51.100.77" || secondPage.Data[1].UserAgent == nil ||
		*secondPage.Data[1].UserAgent != "LegacyAgent" {
		t.Errorf("legacy failure = %+v, want stored IP and sanitized agent", secondPage.Data[1])
	}

	// An ANALYST without audit:read can read only their own history.
	if denied := get(router, "/api/v1/audit-events", "", bearer(analystToken)); denied.Code != http.StatusForbidden {
		t.Fatalf("analyst GET /api/v1/audit-events = %d, want 403", denied.Code)
	}
	analystHistory := get(router, "/api/v1/me/login-history", "", bearer(analystToken))
	if analystHistory.Code != http.StatusOK {
		t.Fatalf("analyst GET /api/v1/me/login-history = %d, want 200: %s", analystHistory.Code, analystHistory.Body)
	}
	var analystBody loginHistoryBody
	decodeJSON(t, analystHistory, &analystBody)
	if analystBody.Pagination.TotalItems != 1 || len(analystBody.Data) != 1 {
		t.Fatalf("analyst history = %+v, want only their own login", analystBody)
	}
	if analystBody.Data[0].ClientIP == nil || *analystBody.Data[0].ClientIP != "203.0.113.60" ||
		analystBody.Data[0].UserAgent == nil || *analystBody.Data[0].UserAgent != "Analyst Agent" {
		t.Errorf("analyst entry = %+v, want their own trusted IP and agent", analystBody.Data[0])
	}

	invalid := []string{
		"/api/v1/me/login-history?page=0",
		"/api/v1/me/login-history?pageSize=0",
		"/api/v1/me/login-history?pageSize=101",
		"/api/v1/me/login-history?page=nope",
		"/api/v1/me/login-history?email=someone",
	}
	for _, target := range invalid {
		response := get(router, target, "", bearer(adminToken))
		if response.Code != http.StatusBadRequest {
			t.Errorf("GET %s = %d, want 400: %s", target, response.Code, response.Body)
		}
	}
	if response := get(router, "/api/v1/me/login-history", "", nil); response.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated GET /api/v1/me/login-history = %d, want 401", response.Code)
	}
}

func TestLoginHistoryUsesStableUserAfterEmailChange(t *testing.T) {
	router, service, database := newProxiedAccountRouter(t)
	admin := createTestAdmin(t, service)
	token := loginTokenWithRequest(t, router, authTestEmail, authTestPassword,
		"192.0.2.10:4444", map[string]string{"User-Agent": "First Agent"})
	if response := attemptLogin(router, authTestEmail, "wrong password", "192.0.2.10:4444",
		map[string]string{"User-Agent": "Failure Agent"}); response.Code != http.StatusUnauthorized {
		t.Fatalf("failed login = %d, want 401", response.Code)
	}
	if err := database.Exec("UPDATE users SET email = ? WHERE id = ?", "renamed@example.com", admin.ID).Error; err != nil {
		t.Fatalf("rename admin: %v", err)
	}
	if response := attemptLogin(router, authTestEmail, "wrong password", "192.0.2.10:4444",
		map[string]string{"User-Agent": "Old Address Agent"}); response.Code != http.StatusUnauthorized {
		t.Fatalf("old-address failed login = %d, want 401", response.Code)
	}
	response := get(router, "/api/v1/me/login-history", "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me/login-history = %d, want 200: %s", response.Code, response.Body)
	}
	var body loginHistoryBody
	decodeJSON(t, response, &body)
	if body.Pagination.TotalItems != 2 || len(body.Data) != 2 {
		t.Fatalf("history after rename = %+v, want the earlier success and known-target failure only", body)
	}
	for _, entry := range body.Data {
		if entry.UserAgent != nil && *entry.UserAgent == "Old Address Agent" {
			t.Error("a failure sent to the old address was linked after the email changed")
		}
	}
}

func newProxiedAccountRouter(t *testing.T) (http.Handler, *auth.Service, *gorm.DB) {
	t.Helper()
	database := databasetest.New(t)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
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
		Logger:         logger,
		Auth:           service,
		AuditDatabase:  database,
		PublicURL:      authTestPublicURL,
		TrustedProxies: []string{"192.0.2.0/24"},
	})
	return router, service, database
}

func loginTokenWithRequest(
	t *testing.T, router http.Handler, email, password, remoteAddr string, headers map[string]string,
) string {
	t.Helper()
	response := attemptLogin(router, email, password, remoteAddr, headers)
	if response.Code != http.StatusOK {
		t.Fatalf("Login(%q) = %d, want 200: %s", email, response.Code, response.Body)
	}
	var body struct {
		SessionToken string `json:"sessionToken"`
	}
	decodeJSON(t, response, &body)
	if body.SessionToken == "" {
		t.Fatalf("Login(%q) returned no session token", email)
	}
	return body.SessionToken
}

func attemptLogin(
	router http.Handler, email, password, remoteAddr string, headers map[string]string,
) *httptest.ResponseRecorder {
	body := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	request.RemoteAddr = remoteAddr
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func insertLegacyLoginAudit(
	t *testing.T, database *gorm.DB, userID, outcome string, sourceIP any, changes string, createdAt time.Time,
) {
	t.Helper()
	err := database.Exec(`
		INSERT INTO audit_events (
			event_name, event_category, event_outcome, actor_type, target_type,
			target_id, action, changes, source_ip, created_at
		) VALUES (
			'simple_siem.auth.login', 'AUTHENTICATION', ?, 'ANONYMOUS', 'USER',
			?, 'login', ?::jsonb, ?::inet, ?
		)`, outcome, userID, changes, sourceIP, createdAt).Error
	if err != nil {
		t.Fatalf("insert legacy login audit: %v", err)
	}
}

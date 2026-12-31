package auth

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"gorm.io/gorm"
)

func TestSanitizeUserAgent(t *testing.T) {
	tests := []struct {
		name  string
		agent string
		want  string
	}{
		{"short", "test-agent", "test-agent"},
		{"invalid utf8", "foo\xff", "foo"},
		{"control characters", "Browser\t1.0\r\n", "Browser1.0"},
		{"surrounding space", "  Browser 1.0  ", "Browser 1.0"},
		{"controls only", "\t\r\n", ""},
		{"long ascii", strings.Repeat("a", 600), strings.Repeat("a", 512)},
		{"multibyte at the boundary", strings.Repeat("a", 511) + "é", strings.Repeat("a", 511)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := sanitizeUserAgent(test.agent)
			if got != test.want {
				t.Errorf("sanitizeUserAgent(%q) = %q (%d bytes), want %q (%d bytes)",
					test.agent, got, len(got), test.want, len(test.want))
			}
		})
	}
}

func TestLoginAuditStoresSanitizedUserAgent(t *testing.T) {
	test := newTestService(t)
	user := test.createAdmin(t, testEmail)

	longAgent := "Browser\t1.0\n" + strings.Repeat("x", 600)
	result, err := test.service.Login(
		context.Background(),
		LoginRequest{Email: testEmail, Password: testPassword},
		ClientInfo{
			IP:        net.ParseIP("192.0.2.7"),
			UserAgent: longAgent,
			RequestID: "ua-success",
		},
	)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	wantSuccessAgent := "Browser1.0" + strings.Repeat("x", 512-len("Browser1.0"))
	events := authLoginEvents(t, test.database, user.ID)
	if len(events) != 1 {
		t.Fatalf("successful login wrote %d login audit events, want 1", len(events))
	}
	changes := storedChanges(t, events[0])
	if changes["userAgent"] != wantSuccessAgent {
		t.Errorf("success audit userAgent = %q, want the sanitized bounded value", changes["userAgent"])
	}
	if events[0].SourceIP == nil || *events[0].SourceIP != "192.0.2.7" {
		t.Errorf("success audit source ip = %v, want 192.0.2.7", events[0].SourceIP)
	}
	if session := readSessionByUser(t, test.database, testEmail); session.UserAgent != wantSuccessAgent {
		t.Errorf("session user agent = %q, want the sanitized bounded value", session.UserAgent)
	}

	_, err = test.service.Login(
		context.Background(),
		LoginRequest{Email: testEmail, Password: "wrong password"},
		ClientInfo{
			IP:        net.ParseIP("198.51.100.9"),
			UserAgent: "Bad\tAgent\r\n",
			RequestID: "ua-failure",
		},
	)
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("failed Login error = %v, want ErrInvalidCredentials", err)
	}
	events = authLoginEvents(t, test.database, user.ID)
	if len(events) != 2 {
		t.Fatalf("failed login wrote %d login audit events, want 2 total", len(events))
	}
	failed := events[1]
	if failed.EventOutcome != "FAILED" {
		t.Errorf("failed login outcome = %q, want FAILED", failed.EventOutcome)
	}
	failureChanges := storedChanges(t, failed)
	if failureChanges["userAgent"] != "BadAgent" {
		t.Errorf("failure audit userAgent = %v, want BadAgent", failureChanges["userAgent"])
	}
	if failureChanges["reason"] != "invalid_credentials" {
		t.Errorf("failure audit reason = %v, want invalid_credentials", failureChanges["reason"])
	}
	if failed.SourceIP == nil || *failed.SourceIP != "198.51.100.9" {
		t.Errorf("failure audit source ip = %v, want 198.51.100.9", failed.SourceIP)
	}
	if result.Token == "" {
		t.Error("successful login returned no token")
	}
}

func TestLoginHistoryUsesStableUserAndShowsLegacyGaps(t *testing.T) {
	test := newTestService(t)
	alice := test.createAdmin(t, testEmail)
	bob := test.createAdmin(t, "bob@example.com")

	aliceResult, err := test.service.Login(
		context.Background(),
		LoginRequest{Email: testEmail, Password: testPassword},
		ClientInfo{IP: net.ParseIP("192.0.2.10"), UserAgent: "Alice Agent/1.0", RequestID: "alice-ok"},
	)
	if err != nil {
		t.Fatalf("Alice Login: %v", err)
	}
	aliceActor, err := test.service.Authenticate(context.Background(), aliceResult.Token)
	if err != nil {
		t.Fatalf("Authenticate Alice: %v", err)
	}
	if _, err := test.service.Login(
		context.Background(),
		LoginRequest{Email: testEmail, Password: "wrong password"},
		ClientInfo{IP: net.ParseIP("198.51.100.20"), UserAgent: "Bad\tAgent", RequestID: "alice-fail"},
	); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Alice failed login error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := test.service.Login(
		context.Background(),
		LoginRequest{Email: "nobody@example.com", Password: "wrong password"},
		ClientInfo{IP: net.ParseIP("203.0.113.5"), UserAgent: "Unknown Agent", RequestID: "unknown-fail"},
	); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown failed login error = %v, want ErrInvalidCredentials", err)
	}
	bobResult, err := test.service.Login(
		context.Background(),
		LoginRequest{Email: "bob@example.com", Password: testPassword},
		ClientInfo{IP: net.ParseIP("192.0.2.99"), UserAgent: "Bob Agent", RequestID: "bob-ok"},
	)
	if err != nil {
		t.Fatalf("Bob Login: %v", err)
	}
	bobActor, err := test.service.Authenticate(context.Background(), bobResult.Token)
	if err != nil {
		t.Fatalf("Authenticate Bob: %v", err)
	}

	// Legacy rows predate user-agent storage and may lack a source address.
	insertLoginAudit(t, test.database, alice.ID, "SUCCESS", nil, `{"provider":"local"}`, time.Now().Add(-48*time.Hour))
	insertLoginAudit(t, test.database, alice.ID, "FAILED", "198.51.100.5", `{"reason":"invalid_credentials","userAgent":"Legacy\tAgent"}`, time.Now().Add(-72*time.Hour))
	insertLoginAudit(t, test.database, "unknown", "FAILED", "203.0.113.6", `{"reason":"invalid_credentials"}`, time.Now().Add(-96*time.Hour))

	// A changed email must not detach earlier failures from the stable user id
	// or attach later failures sent to the old address.
	if err := test.database.Exec(
		"UPDATE users SET email = ? WHERE id = ?", "alice-new@example.com", alice.ID,
	).Error; err != nil {
		t.Fatalf("change Alice email: %v", err)
	}
	if _, err := test.service.Login(
		context.Background(),
		LoginRequest{Email: testEmail, Password: "wrong password"},
		ClientInfo{IP: net.ParseIP("203.0.113.7"), UserAgent: "Old Address", RequestID: "stale-email-fail"},
	); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old-address failed login error = %v, want ErrInvalidCredentials", err)
	}

	firstPage, total, err := test.service.ListLoginHistory(context.Background(), aliceActor, 1, 2)
	if err != nil {
		t.Fatalf("ListLoginHistory page 1: %v", err)
	}
	if total != 4 {
		t.Fatalf("Alice login history total = %d, want 4 attributable records", total)
	}
	if len(firstPage) != 2 {
		t.Fatalf("page 1 has %d records, want 2", len(firstPage))
	}
	if firstPage[0].Outcome != "FAILED" || firstPage[0].ClientIP == nil ||
		*firstPage[0].ClientIP != "198.51.100.20" || firstPage[0].UserAgent == nil ||
		*firstPage[0].UserAgent != "BadAgent" {
		t.Errorf("newest record = %+v, want attributed failure with IP and sanitized user agent", firstPage[0])
	}
	if firstPage[1].Outcome != "SUCCESS" || firstPage[1].ClientIP == nil ||
		*firstPage[1].ClientIP != "192.0.2.10" || firstPage[1].UserAgent == nil ||
		*firstPage[1].UserAgent != "Alice Agent/1.0" {
		t.Errorf("second record = %+v, want attributed success with IP and user agent", firstPage[1])
	}

	secondPage, total, err := test.service.ListLoginHistory(context.Background(), aliceActor, 2, 2)
	if err != nil {
		t.Fatalf("ListLoginHistory page 2: %v", err)
	}
	if total != 4 || len(secondPage) != 2 {
		t.Fatalf("page 2 = %d records with total %d, want 2 of 4", len(secondPage), total)
	}
	if secondPage[0].Outcome != "SUCCESS" || secondPage[0].ClientIP != nil || secondPage[0].UserAgent != nil {
		t.Errorf("legacy success = %+v, want missing IP and user agent as nil", secondPage[0])
	}
	if secondPage[1].Outcome != "FAILED" || secondPage[1].ClientIP == nil ||
		*secondPage[1].ClientIP != "198.51.100.5" || secondPage[1].UserAgent == nil ||
		*secondPage[1].UserAgent != "LegacyAgent" {
		t.Errorf("legacy failure = %+v, want stored IP and sanitized user agent", secondPage[1])
	}

	bobPage, bobTotal, err := test.service.ListLoginHistory(context.Background(), bobActor, 1, 50)
	if err != nil {
		t.Fatalf("ListLoginHistory for Bob: %v", err)
	}
	if bobTotal != 1 || len(bobPage) != 1 {
		t.Fatalf("Bob login history = %d records (total %d), want only his own success", len(bobPage), bobTotal)
	}
	if bobPage[0].ClientIP == nil || *bobPage[0].ClientIP != "192.0.2.99" ||
		bobPage[0].UserAgent == nil || *bobPage[0].UserAgent != "Bob Agent" {
		t.Errorf("Bob record = %+v, want his own login", bobPage[0])
	}
	if bobPage[0].ID == firstPage[0].ID || bobPage[0].ID == firstPage[1].ID {
		t.Errorf("Bob record id %q matches an Alice record", bobPage[0].ID)
	}
	if bobUser, _, err := test.service.CurrentUser(context.Background(), bobActor); err != nil || bobUser.ID != bob.ID {
		t.Errorf("Bob current user = %+v (%v), want %s", bobUser, err, bob.ID)
	}

	if _, _, err := test.service.ListLoginHistory(context.Background(), aliceActor, 0, 20); !errors.Is(err, audit.ErrInvalidPage) {
		t.Errorf("ListLoginHistory page 0 error = %v, want audit.ErrInvalidPage", err)
	}
	for _, pageSize := range []int{0, 101} {
		if _, _, err := test.service.ListLoginHistory(context.Background(), aliceActor, 1, pageSize); err == nil {
			t.Errorf("ListLoginHistory pageSize %d succeeded, want a validation error", pageSize)
		}
	}
}

func insertLoginAudit(
	t *testing.T,
	database *gorm.DB,
	userID, outcome string,
	sourceIP any,
	changes string,
	createdAt time.Time,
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

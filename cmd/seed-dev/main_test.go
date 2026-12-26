package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

func TestRunHelpAndArguments(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantStatus int
		wantStderr string
	}{
		{
			name:       "help flag",
			args:       []string{"--help"},
			wantStatus: 0,
			wantStderr: "usage: seed-dev",
		},
		{
			name:       "unknown flag",
			args:       []string{"--no-such-flag"},
			wantStatus: 2,
			wantStderr: "no-such-flag",
		},
		{
			name:       "unexpected positional argument",
			args:       []string{"extra"},
			wantStatus: 2,
			wantStderr: "usage: seed-dev",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			status := run(context.Background(), testCase.args, mapGetenv(nil), &stdout, &stderr)

			if status != testCase.wantStatus {
				t.Errorf("run() status = %d, want %d", status, testCase.wantStatus)
			}
			if stdout.Len() != 0 {
				t.Errorf("run() stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), testCase.wantStderr) {
				t.Errorf("run() stderr = %q, want substring %q", stderr.String(), testCase.wantStderr)
			}
		})
	}
}

func TestRunRefusesNonDevelopmentEnv(t *testing.T) {
	tests := []struct {
		name string
		env  string
	}{
		{name: "unset", env: ""},
		{name: "production", env: "production"},
		{name: "staging", env: "staging"},
		{name: "uppercase development", env: "DEVELOPMENT"},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			getenv := mapGetenv(map[string]string{
				envNameVariable: testCase.env,
				// Intentionally omit SIMPLE_SIEM_DATABASE_URL to prove DB/config is untouched.
			})

			status := run(context.Background(), nil, getenv, &stdout, &stderr)

			if status != 2 {
				t.Errorf("run() status = %d, want 2", status)
			}
			if stdout.Len() != 0 {
				t.Errorf("run() stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), envNameVariable) {
				t.Errorf("run() stderr = %q, want mention of %s", stderr.String(), envNameVariable)
			}
		})
	}
}

func TestRunValidatesDevAdminInputsEarly(t *testing.T) {
	tests := []struct {
		name       string
		env        map[string]string
		wantStderr string
	}{
		{
			name: "invalid email",
			env: map[string]string{
				envNameVariable: "development",
				emailVariable:   "not-an-email",
			},
			wantStderr: emailVariable,
		},
		{
			name: "display name whitespace only",
			env: map[string]string{
				envNameVariable:     "development",
				displayNameVariable: "   ",
			},
			wantStderr: displayNameVariable,
		},
		{
			name: "display name control character",
			env: map[string]string{
				envNameVariable:     "development",
				displayNameVariable: "Dev\nAdmin",
			},
			wantStderr: displayNameVariable,
		},
		{
			name: "password too short",
			env: map[string]string{
				envNameVariable:  "development",
				passwordVariable: "short",
			},
			wantStderr: passwordVariable,
		},
		{
			name: "password too long",
			env: map[string]string{
				envNameVariable:  "development",
				passwordVariable: strings.Repeat("a", 129),
			},
			wantStderr: passwordVariable,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			// Omit SIMPLE_SIEM_DATABASE_URL to ensure validation fails before DB/config load.
			status := run(context.Background(), nil, mapGetenv(testCase.env), &stdout, &stderr)

			if status != 2 {
				t.Errorf("run() status = %d, want 2 (stderr: %s)", status, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("run() stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), testCase.wantStderr) {
				t.Errorf("run() stderr = %q, want substring %q", stderr.String(), testCase.wantStderr)
			}
		})
	}
}

func TestLoadDevAdminConfigDefaultsAndOverrides(t *testing.T) {
	defaults, err := loadDevAdminConfig(mapGetenv(nil))
	if err != nil {
		t.Fatalf("loadDevAdminConfig(defaults) error = %v", err)
	}
	if defaults.email != defaultAdminEmail {
		t.Errorf("default email = %q, want %q", defaults.email, defaultAdminEmail)
	}
	if defaults.password != defaultAdminPassword {
		t.Errorf("default password = %q, want %q", defaults.password, defaultAdminPassword)
	}
	if defaults.displayName != defaultAdminDisplayName {
		t.Errorf("default displayName = %q, want %q", defaults.displayName, defaultAdminDisplayName)
	}
	if defaults.loginURL != "http://127.0.0.1:5173" {
		t.Errorf("default loginURL = %q, want http://127.0.0.1:5173", defaults.loginURL)
	}

	overrides, err := loadDevAdminConfig(mapGetenv(map[string]string{
		emailVariable:       " Custom.Admin@Example.COM ",
		passwordVariable:    "custom-dev-password-123",
		displayNameVariable: " Custom Admin ",
		webPortVariable:     "5199",
	}))
	if err != nil {
		t.Fatalf("loadDevAdminConfig(overrides) error = %v", err)
	}
	if overrides.email != "custom.admin@example.com" {
		t.Errorf("override email = %q, want custom.admin@example.com", overrides.email)
	}
	if overrides.password != "custom-dev-password-123" {
		t.Errorf("override password = %q, want custom-dev-password-123", overrides.password)
	}
	if overrides.displayName != "Custom Admin" {
		t.Errorf("override displayName = %q, want Custom Admin", overrides.displayName)
	}
	if overrides.loginURL != "http://127.0.0.1:5199" {
		t.Errorf("override loginURL = %q, want http://127.0.0.1:5199", overrides.loginURL)
	}
}

func TestRunSeedsFreshUnmigratedDatabase(t *testing.T) {
	testDatabase, databaseURL := databasetest.NewUnmigrated(t)
	getenv := mapGetenv(map[string]string{
		envNameVariable:            "development",
		"SIMPLE_SIEM_DATABASE_URL": databaseURL,
	})

	var stdout, stderr bytes.Buffer
	status := run(t.Context(), nil, getenv, &stdout, &stderr)
	if status != 0 {
		t.Fatalf("run() status = %d, stderr = %s", status, stderr.String())
	}

	output := stdout.String()
	for _, want := range []string{
		"dev admin created",
		defaultAdminEmail,
		defaultAdminPassword,
		"http://127.0.0.1:5173",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("stdout %q does not contain %q", output, want)
		}
	}

	authService := newTestAuthService(t, testDatabase)
	loginResult, err := authService.Login(t.Context(), auth.LoginRequest{
		Email:    defaultAdminEmail,
		Password: defaultAdminPassword,
	}, auth.ClientInfo{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("Login with seeded credentials failed: %v", err)
	}
	if loginResult.User.Status != auth.StatusActive {
		t.Errorf("seeded user status = %q, want %q", loginResult.User.Status, auth.StatusActive)
	}
	if len(loginResult.Roles) != 1 || loginResult.Roles[0] != auth.RoleAdmin {
		t.Errorf("seeded user roles = %v, want [%s]", loginResult.Roles, auth.RoleAdmin)
	}

	assertNoPlaintextPassword(t, testDatabase, defaultAdminPassword)
}

func TestRunIdempotentPreservesActiveSessions(t *testing.T) {
	testDatabase, databaseURL := databasetest.NewUnmigrated(t)
	getenv := mapGetenv(map[string]string{
		envNameVariable:            "development",
		"SIMPLE_SIEM_DATABASE_URL": databaseURL,
	})

	var firstStdout, firstStderr bytes.Buffer
	if status := run(t.Context(), nil, getenv, &firstStdout, &firstStderr); status != 0 {
		t.Fatalf("first run() status = %d, stderr = %s", status, firstStderr.String())
	}

	authService := newTestAuthService(t, testDatabase)
	loginResult, err := authService.Login(t.Context(), auth.LoginRequest{
		Email:    defaultAdminEmail,
		Password: defaultAdminPassword,
	}, auth.ClientInfo{IP: net.ParseIP("127.0.0.1"), UserAgent: "browser-test"})
	if err != nil {
		t.Fatalf("Login before second seed: %v", err)
	}

	var secondStdout, secondStderr bytes.Buffer
	if status := run(t.Context(), nil, getenv, &secondStdout, &secondStderr); status != 0 {
		t.Fatalf("second run() status = %d, stderr = %s", status, secondStderr.String())
	}
	if !strings.Contains(secondStdout.String(), "dev admin verified") {
		t.Errorf("second stdout = %q, want %q", secondStdout.String(), "dev admin verified")
	}

	actor, err := authService.Authenticate(t.Context(), loginResult.Token)
	if err != nil {
		t.Fatalf("active session was invalidated after idempotent re-run: %v", err)
	}
	if actor.Email != defaultAdminEmail {
		t.Errorf("authenticated actor email = %q, want %q", actor.Email, defaultAdminEmail)
	}
}

func TestRunSelfHealsDriftedPassword(t *testing.T) {
	testDatabase, databaseURL := databasetest.NewUnmigrated(t)
	getenv := mapGetenv(map[string]string{
		envNameVariable:            "development",
		"SIMPLE_SIEM_DATABASE_URL": databaseURL,
	})

	var stdout, stderr bytes.Buffer
	if status := run(t.Context(), nil, getenv, &stdout, &stderr); status != 0 {
		t.Fatalf("initial run() status = %d, stderr = %s", status, stderr.String())
	}

	authService := newTestAuthService(t, testDatabase)
	driftedPassword := "drifted-dev-password-999"
	if _, err := authService.ResetPassword(t.Context(), defaultAdminEmail, driftedPassword); err != nil {
		t.Fatalf("ResetPassword to drifted value: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if status := run(t.Context(), nil, getenv, &stdout, &stderr); status != 0 {
		t.Fatalf("heal run() status = %d, stderr = %s", status, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dev admin healed") {
		t.Errorf("heal stdout = %q, want %q", stdout.String(), "dev admin healed")
	}

	if _, err := authService.Login(t.Context(), auth.LoginRequest{
		Email:    defaultAdminEmail,
		Password: driftedPassword,
	}, auth.ClientInfo{IP: net.ParseIP("127.0.0.1")}); err == nil {
		t.Fatal("Login with drifted password succeeded after heal, want failure")
	}

	if _, err := authService.Login(t.Context(), auth.LoginRequest{
		Email:    defaultAdminEmail,
		Password: defaultAdminPassword,
	}, auth.ClientInfo{IP: net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatalf("Login with expected dev password failed after heal: %v", err)
	}
}

func TestRunSelfHealsStatusAndMissingAdminRole(t *testing.T) {
	testDatabase, databaseURL := databasetest.NewUnmigrated(t)
	getenv := mapGetenv(map[string]string{
		envNameVariable:            "development",
		"SIMPLE_SIEM_DATABASE_URL": databaseURL,
	})

	var stdout, stderr bytes.Buffer
	if status := run(t.Context(), nil, getenv, &stdout, &stderr); status != 0 {
		t.Fatalf("initial run() status = %d, stderr = %s", status, stderr.String())
	}

	if err := testDatabase.Exec("UPDATE users SET status = ? WHERE email = ?", auth.StatusDisabled, defaultAdminEmail).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if err := testDatabase.Exec(
		"DELETE FROM user_roles WHERE user_id = (SELECT id FROM users WHERE email = ?) AND role_name = ?",
		defaultAdminEmail, auth.RoleAdmin,
	).Error; err != nil {
		t.Fatalf("delete ADMIN role: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if status := run(t.Context(), nil, getenv, &stdout, &stderr); status != 0 {
		t.Fatalf("heal run() status = %d, stderr = %s", status, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dev admin healed") {
		t.Errorf("heal stdout = %q, want %q", stdout.String(), "dev admin healed")
	}

	authService := newTestAuthService(t, testDatabase)
	loginResult, err := authService.Login(t.Context(), auth.LoginRequest{
		Email:    defaultAdminEmail,
		Password: defaultAdminPassword,
	}, auth.ClientInfo{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("Login after status/role heal: %v", err)
	}
	if loginResult.User.Status != auth.StatusActive {
		t.Errorf("healed user status = %q, want %q", loginResult.User.Status, auth.StatusActive)
	}
	if len(loginResult.Roles) != 1 || loginResult.Roles[0] != auth.RoleAdmin {
		t.Errorf("healed user roles = %v, want [%s]", loginResult.Roles, auth.RoleAdmin)
	}
}

func TestRunSelfHealsMissingLocalIdentity(t *testing.T) {
	testDatabase, databaseURL := databasetest.NewUnmigrated(t)
	getenv := mapGetenv(map[string]string{
		envNameVariable:            "development",
		"SIMPLE_SIEM_DATABASE_URL": databaseURL,
	})

	var stdout, stderr bytes.Buffer
	if status := run(t.Context(), nil, getenv, &stdout, &stderr); status != 0 {
		t.Fatalf("initial run() status = %d, stderr = %s", status, stderr.String())
	}

	if err := testDatabase.Exec(
		"DELETE FROM user_identities WHERE user_id = (SELECT id FROM users WHERE email = ?) AND provider = ?",
		defaultAdminEmail, auth.ProviderLocal,
	).Error; err != nil {
		t.Fatalf("delete local identity: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if status := run(t.Context(), nil, getenv, &stdout, &stderr); status != 0 {
		t.Fatalf("heal run() status = %d, stderr = %s", status, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dev admin healed") {
		t.Errorf("heal stdout = %q, want %q", stdout.String(), "dev admin healed")
	}

	authService := newTestAuthService(t, testDatabase)
	if _, err := authService.Login(t.Context(), auth.LoginRequest{
		Email:    defaultAdminEmail,
		Password: defaultAdminPassword,
	}, auth.ClientInfo{IP: net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatalf("Login after missing local identity heal: %v", err)
	}
}

func TestRunUsesEnvOverrides(t *testing.T) {
	testDatabase, databaseURL := databasetest.NewUnmigrated(t)
	customEmail := "override@simple-siem.local"
	customPassword := "override-dev-password-123"
	customDisplayName := "Override Admin"

	getenv := mapGetenv(map[string]string{
		envNameVariable:            "development",
		"SIMPLE_SIEM_DATABASE_URL": databaseURL,
		emailVariable:              customEmail,
		passwordVariable:           customPassword,
		displayNameVariable:        customDisplayName,
		webPortVariable:            "5180",
	})

	var stdout, stderr bytes.Buffer
	if status := run(t.Context(), nil, getenv, &stdout, &stderr); status != 0 {
		t.Fatalf("run() status = %d, stderr = %s", status, stderr.String())
	}

	output := stdout.String()
	for _, want := range []string{customEmail, customPassword, "http://127.0.0.1:5180"} {
		if !strings.Contains(output, want) {
			t.Errorf("stdout %q does not contain %q", output, want)
		}
	}

	authService := newTestAuthService(t, testDatabase)
	loginResult, err := authService.Login(t.Context(), auth.LoginRequest{
		Email:    customEmail,
		Password: customPassword,
	}, auth.ClientInfo{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("Login with override credentials: %v", err)
	}
	if loginResult.User.DisplayName != customDisplayName {
		t.Errorf("displayName = %q, want %q", loginResult.User.DisplayName, customDisplayName)
	}
}

func newTestAuthService(t *testing.T, databaseConnection *gorm.DB) *auth.Service {
	t.Helper()
	service, err := auth.NewService(
		t.Context(),
		databaseConnection,
		auth.Settings{IdleTimeout: 30 * time.Minute, AbsoluteLifetime: 12 * time.Hour},
		slog.New(slog.NewJSONHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return service
}

func assertNoPlaintextPassword(t *testing.T, databaseConnection *gorm.DB, password string) {
	t.Helper()
	var identityRows, auditRows string
	if err := databaseConnection.Raw(
		"SELECT COALESCE(jsonb_agg(user_identities)::text, '') FROM user_identities",
	).Scan(&identityRows).Error; err != nil {
		t.Fatalf("query user_identities: %v", err)
	}
	if err := databaseConnection.Raw(
		"SELECT COALESCE(jsonb_agg(changes)::text, '') FROM audit_events",
	).Scan(&auditRows).Error; err != nil {
		t.Fatalf("query audit_events: %v", err)
	}
	if strings.Contains(identityRows, password) {
		t.Errorf("user_identities contains plaintext password")
	}
	if strings.Contains(auditRows, password) {
		t.Errorf("audit_events.changes contains plaintext password")
	}
}

func mapGetenv(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

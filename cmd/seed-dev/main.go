package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"gorm.io/gorm"
)

const (
	defaultAdminEmail       = "admin@simple-siem.local"
	defaultAdminPassword    = "simple_siem_dev"
	defaultAdminDisplayName = "Dev Admin"
	defaultWebPort          = "5173"

	envNameVariable     = "SIMPLE_SIEM_ENV"
	emailVariable       = "DEV_ADMIN_EMAIL"
	passwordVariable    = "DEV_ADMIN_PASSWORD"
	displayNameVariable = "DEV_ADMIN_DISPLAY_NAME"
	webPortVariable     = "WEB_PORT"

	usage = `usage: seed-dev

Ensures the deterministic development admin account exists in PostgreSQL.
Refuses to run unless SIMPLE_SIEM_ENV=development.`
)

type devAdminConfig struct {
	email       string
	displayName string
	password    string
	loginURL    string
}

type existingUserRow struct {
	ID     string `gorm:"column:id"`
	Status string `gorm:"column:status"`
}

type localIdentityRow struct {
	ID           string  `gorm:"column:id"`
	PasswordHash *string `gorm:"column:password_hash"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// run validates the development environment and admin inputs before touching
// PostgreSQL, migrates if needed, and creates or heals the dev admin account.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("seed-dev", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprintln(stderr, usage) }
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return 2
	}

	// Refuse non-development environments before loading config or opening a DB.
	if environment := getenv(envNameVariable); environment != string(config.EnvironmentDevelopment) {
		_, _ = fmt.Fprintf(stderr, "refusing to seed dev admin: %s=%q (must be %q)\n",
			envNameVariable, environment, config.EnvironmentDevelopment)
		return 2
	}

	adminConfig, err := loadDevAdminConfig(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}

	settings, err := config.Load(getenv)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	databaseConnection, err := database.Open(ctx, settings)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open database: %v\n", err)
		return 1
	}
	defer closeDatabase(databaseConnection, logger)

	if _, err := database.Migrate(ctx, databaseConnection); err != nil {
		_, _ = fmt.Fprintf(stderr, "migrate database: %v\n", err)
		return 1
	}

	authService, err := auth.NewService(ctx, databaseConnection, auth.Settings{
		IdleTimeout:      settings.SessionIdleTimeout,
		AbsoluteLifetime: settings.SessionAbsoluteLifetime,
	}, logger)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "build auth service: %v\n", err)
		return 1
	}

	outcome, err := ensureDevAdmin(ctx, databaseConnection, authService, adminConfig)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "dev admin %s: email=%s password=%s url=%s\n",
		outcome, adminConfig.email, adminConfig.password, adminConfig.loginURL)
	return 0
}

func loadDevAdminConfig(getenv func(string) string) (devAdminConfig, error) {
	email, err := auth.NormalizeEmail(cmp.Or(getenv(emailVariable), defaultAdminEmail))
	if err != nil {
		return devAdminConfig{}, fmt.Errorf("%s: %w", emailVariable, err)
	}
	displayName, err := auth.NormalizeDisplayName(cmp.Or(getenv(displayNameVariable), defaultAdminDisplayName))
	if err != nil {
		return devAdminConfig{}, fmt.Errorf("%s: %w", displayNameVariable, err)
	}
	password := cmp.Or(getenv(passwordVariable), defaultAdminPassword)
	if err := auth.ValidatePassword(password); err != nil {
		return devAdminConfig{}, fmt.Errorf("%s: %w", passwordVariable, err)
	}
	webPort := cmp.Or(getenv(webPortVariable), defaultWebPort)
	return devAdminConfig{
		email:       email,
		displayName: displayName,
		password:    password,
		loginURL:    fmt.Sprintf("http://127.0.0.1:%s", webPort),
	}, nil
}

func ensureDevAdmin(ctx context.Context, databaseConnection *gorm.DB, authService *auth.Service, adminConfig devAdminConfig) (string, error) {
	var existingUser existingUserRow
	err := databaseConnection.WithContext(ctx).
		Model(&auth.User{}).
		Select("id::text AS id, status").
		Where("email = ?", adminConfig.email).
		Take(&existingUser).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if _, err := authService.CreateAdmin(ctx, adminConfig.email, adminConfig.displayName, adminConfig.password); err != nil {
			return "", fmt.Errorf("create dev admin: %w", err)
		}
		return "created", nil
	}
	if err != nil {
		return "", fmt.Errorf("lookup dev admin: %w", err)
	}

	var identity localIdentityRow
	identityErr := databaseConnection.WithContext(ctx).
		Model(&auth.Identity{}).
		Select("id::text AS id, password_hash").
		Where("user_id = ? AND provider = ?", existingUser.ID, auth.ProviderLocal).
		Take(&identity).Error
	if identityErr != nil && !errors.Is(identityErr, gorm.ErrRecordNotFound) {
		return "", fmt.Errorf("lookup local identity: %w", identityErr)
	}
	hasLocalIdentity := identityErr == nil

	passwordMatches := false
	if hasLocalIdentity && identity.PasswordHash != nil {
		matched, verifyErr := auth.VerifyPassword(ctx, adminConfig.password, *identity.PasswordHash)
		if verifyErr != nil && ctx.Err() != nil {
			return "", verifyErr
		}
		passwordMatches = verifyErr == nil && matched
	}

	var adminRoleCount int64
	if err := databaseConnection.WithContext(ctx).
		Raw("SELECT count(*) FROM user_roles WHERE user_id = ? AND role_name = ?", existingUser.ID, auth.RoleAdmin).
		Scan(&adminRoleCount).Error; err != nil {
		return "", fmt.Errorf("check admin role: %w", err)
	}
	hasAdminRole := adminRoleCount > 0

	// Return without mutating rows or sessions when the account is already healthy.
	if existingUser.Status == auth.StatusActive && hasAdminRole && passwordMatches {
		return "verified", nil
	}

	if err := healDevAdmin(ctx, databaseConnection, authService, existingUser, hasLocalIdentity, passwordMatches, hasAdminRole, adminConfig); err != nil {
		return "", err
	}
	return "healed", nil
}

func healDevAdmin(
	ctx context.Context,
	databaseConnection *gorm.DB,
	authService *auth.Service,
	existingUser existingUserRow,
	hasLocalIdentity bool,
	passwordMatches bool,
	hasAdminRole bool,
	adminConfig devAdminConfig,
) error {
	if !passwordMatches {
		if hasLocalIdentity {
			if _, err := authService.ResetPassword(ctx, adminConfig.email, adminConfig.password); err != nil {
				return fmt.Errorf("reset dev admin password: %w", err)
			}
		} else {
			if err := createLocalIdentity(ctx, databaseConnection, existingUser.ID, adminConfig.password); err != nil {
				return err
			}
		}
	}

	if existingUser.Status == auth.StatusActive && hasAdminRole {
		return nil
	}

	return databaseConnection.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(
			"UPDATE users SET status = ?, version = version + 1, updated_at = now() WHERE id = ?",
			auth.StatusActive, existingUser.ID,
		).Error; err != nil {
			return fmt.Errorf("restore dev admin status: %w", err)
		}
		if !hasAdminRole {
			if err := tx.Exec(
				"INSERT INTO user_roles (user_id, role_name) VALUES (?, ?) ON CONFLICT (user_id, role_name) DO NOTHING",
				existingUser.ID, auth.RoleAdmin,
			).Error; err != nil {
				return fmt.Errorf("restore dev admin role: %w", err)
			}
		}
		return audit.Record(tx, audit.Event{
			EventName:     "simple_siem.user.updated",
			EventCategory: "USER",
			EventOutcome:  "SUCCESS",
			ActorType:     "SYSTEM",
			TargetType:    "USER",
			TargetID:      existingUser.ID,
			Action:        "heal_dev_admin",
			Changes: map[string]any{
				"email":          adminConfig.email,
				"status":         auth.StatusActive,
				"restoredAdmin":  !hasAdminRole,
				"restoredStatus": existingUser.Status != auth.StatusActive,
				"via":            "seed-dev",
			},
		})
	})
}

func createLocalIdentity(ctx context.Context, databaseConnection *gorm.DB, userID, password string) error {
	passwordHash, err := auth.HashPassword(ctx, password)
	if err != nil {
		return fmt.Errorf("hash dev admin password: %w", err)
	}
	return databaseConnection.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		identity := auth.Identity{
			UserID:       userID,
			Provider:     auth.ProviderLocal,
			Subject:      userID,
			PasswordHash: &passwordHash,
		}
		if err := tx.Create(&identity).Error; err != nil {
			return fmt.Errorf("create dev admin local identity: %w", err)
		}
		if err := tx.Exec("DELETE FROM sessions WHERE user_id = ?", userID).Error; err != nil {
			return fmt.Errorf("clear stale dev admin sessions: %w", err)
		}
		return audit.Record(tx, audit.Event{
			EventName:     "simple_siem.auth.password_reset",
			EventCategory: "AUTHENTICATION",
			EventOutcome:  "SUCCESS",
			ActorType:     "SYSTEM",
			TargetType:    "USER",
			TargetID:      userID,
			Action:        "heal_dev_admin_identity",
			Changes:       map[string]any{"via": "seed-dev"},
		})
	})
}

func closeDatabase(databaseConnection *gorm.DB, logger *slog.Logger) {
	sqlDatabase, err := databaseConnection.DB()
	if err != nil {
		logger.Error("get database connection pool", "error", err)
		return
	}
	if err := sqlDatabase.Close(); err != nil {
		logger.Error("close database connection pool", "error", err)
	}
}

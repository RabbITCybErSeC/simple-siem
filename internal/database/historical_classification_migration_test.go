package database_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

func insertMigratedAlert(t *testing.T, db *gorm.DB, createdAt time.Time) string {
	t.Helper()
	var alertID string
	err := db.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, coalescing,
		                    first_event_at, last_event_at, evidence_count, occurrence_count, created_at)
		VALUES ('legacy-detection', '1.0.0', gen_random_uuid()::text, 1, '{}'::jsonb, '{}'::jsonb,
		        'Historical alert', 'HIGH', 'OPEN', false, ?, ?, 1, 1, ?)
		RETURNING id::text AS id`,
		createdAt.Add(-5*time.Minute), createdAt, createdAt).Scan(&alertID).Error
	if err != nil {
		t.Fatalf("insert migrated alert: %v", err)
	}
	return alertID
}

func TestMigration25MarksOnlyEligiblePreScopingHistoricalAlerts(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	provider, err := database.MigrationProviderForTest(ctx, db)
	if err != nil {
		t.Fatalf("MigrationProviderForTest: %v", err)
	}
	if _, err := provider.DownTo(ctx, 20); err != nil {
		t.Fatalf("DownTo 20: %v", err)
	}
	historicalID := insertMigratedAlert(t, db, time.Now().Add(-time.Hour))
	var malformedID string
	if err := db.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, coalescing,
		                    first_event_at, last_event_at, evidence_count, occurrence_count, created_at)
		VALUES ('Bad ID', '1.0', gen_random_uuid()::text, 1, '{}'::jsonb, '{}'::jsonb,
		        'Malformed historical alert', 'HIGH', 'OPEN', false, now() - interval '1 hour',
		        now() - interval '1 hour', 1, 1, now() - interval '1 hour')
		RETURNING id::text AS id`).Scan(&malformedID).Error; err != nil {
		t.Fatalf("insert malformed pre-scoping alert: %v", err)
	}

	if _, err := provider.UpTo(ctx, 21); err != nil {
		t.Fatalf("UpTo 21: %v", err)
	}
	var migrationBoundary time.Time
	if err := db.Raw(`
		SELECT tstamp + interval '1 second' FROM goose_db_version
		WHERE version_id = 21 AND is_applied`).Scan(&migrationBoundary).Error; err != nil {
		t.Fatalf("read migration 21 timestamp: %v", err)
	}
	newUnclassifiedID := insertMigratedAlert(t, db, migrationBoundary)
	taggedID := insertMigratedAlert(t, db, migrationBoundary)
	if err := db.Exec(
		"UPDATE alerts SET access_tags = '[\"identity\"]'::jsonb WHERE id = ?", taggedID,
	).Error; err != nil {
		t.Fatalf("tag post-scoping alert: %v", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("Up to latest: %v", err)
	}

	var markers []struct {
		ID       string `gorm:"column:id"`
		Legacy   bool   `gorm:"column:access_legacy_snapshot"`
		Class    string `gorm:"column:access_classification"`
		TagsText string `gorm:"column:access_tags"`
	}
	if err := db.Raw(`
		SELECT id::text AS id, access_legacy_snapshot, access_classification, access_tags::text AS access_tags
		FROM alerts WHERE id IN ?`, []string{historicalID, malformedID, newUnclassifiedID, taggedID}).Scan(&markers).Error; err != nil {
		t.Fatalf("read historical markers: %v", err)
	}
	byID := make(map[string]bool, len(markers))
	for _, row := range markers {
		byID[row.ID] = row.Legacy
	}
	if !byID[historicalID] {
		t.Error("pre-scoping historical alert was not marked as legacy eligible")
	}
	if byID[newUnclassifiedID] || byID[taggedID] || byID[malformedID] {
		t.Errorf("ineligible alerts were marked historical: malformed=%t new=%t tagged=%t",
			byID[malformedID], byID[newUnclassifiedID], byID[taggedID])
	}
}

func TestMigration25DownWorksBeforeActivationAndRefusesAfterActivation(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	provider, err := database.MigrationProviderForTest(ctx, db)
	if err != nil {
		t.Fatalf("MigrationProviderForTest: %v", err)
	}
	if _, err := provider.DownTo(ctx, 24); err != nil {
		t.Fatalf("DownTo 24 before activation: %v", err)
	}
	var columns int64
	if err := db.Raw(`
		SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'alerts' AND column_name = 'access_legacy_snapshot'`).Scan(&columns).Error; err != nil {
		t.Fatalf("count marker column after down: %v", err)
	}
	if columns != 0 {
		t.Error("migration 25 down left the historical marker column")
	}
	if _, err := provider.UpTo(ctx, 25); err != nil {
		t.Fatalf("UpTo 25 after down: %v", err)
	}

	var adminID string
	if err := db.Raw(`
		INSERT INTO users (email, display_name, status)
		VALUES ('migration25-admin@example.com', 'Migration 25 Admin', 'ACTIVE')
		RETURNING id::text AS id`).Scan(&adminID).Error; err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	if err := db.Exec(
		"INSERT INTO user_roles (user_id, role_name) VALUES (?, 'ADMIN')", adminID,
	).Error; err != nil {
		t.Fatalf("assign admin: %v", err)
	}
	preview, err := access.LoadPreview(ctx, db)
	if err != nil {
		t.Fatalf("LoadPreview: %v", err)
	}
	if _, err := access.ActivatePolicy(ctx, db, adminID, access.ActivationRequest{
		ExpectedRevision:       preview.State.Revision,
		PreviewFingerprint:     preview.Fingerprint,
		ConfirmAccessLoss:      true,
		ConfirmWritersUpgraded: true,
	}); err != nil {
		t.Fatalf("ActivatePolicy: %v", err)
	}
	if _, err := provider.DownTo(ctx, 24); err == nil {
		t.Fatal("migration 25 down succeeded after activation")
	} else if !strings.Contains(strings.ToLower(err.Error()), "refusing") {
		t.Errorf("migration 25 down error = %v, want refusal after activation", err)
	}
}

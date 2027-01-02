package database_test

import (
	"context"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
)

func TestAccessActivationMigrationRefusesRollbackAfterActivation(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	var adminID string
	if err := db.Raw(`
		INSERT INTO users (email, display_name, status)
		VALUES ('rollback-boundary@example.com', 'Rollback Boundary', 'ACTIVE')
		RETURNING id::text AS id`).Scan(&adminID).Error; err != nil {
		t.Fatalf("insert activation admin: %v", err)
	}
	if err := db.Exec(
		"INSERT INTO user_roles (user_id, role_name) VALUES (?, 'ADMIN')", adminID,
	).Error; err != nil {
		t.Fatalf("assign activation admin: %v", err)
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

	provider, err := database.MigrationProviderForTest(ctx, db)
	if err != nil {
		t.Fatalf("MigrationProviderForTest: %v", err)
	}
	if _, err := provider.DownTo(ctx, 22); err == nil {
		t.Fatal("migration down succeeded after activation")
	} else if !strings.Contains(strings.ToLower(err.Error()), "refusing") {
		t.Errorf("migration down error = %v, want refusal after activation", err)
	}
	if err := db.Exec("UPDATE access_policy SET state = 'PREVIEW' WHERE id").Error; err == nil {
		t.Fatal("active policy was deactivated")
	}
	var maxVersion int64
	if err := db.Raw("SELECT max(version_id) FROM goose_db_version WHERE is_applied").Scan(&maxVersion).Error; err != nil {
		t.Fatalf("read max applied migration: %v", err)
	}
	if maxVersion < 23 {
		t.Errorf("max applied migration after refused rollback = %d, want >= 23", maxVersion)
	}

	// A binary that only knows migrations through 22 is refused by the schema
	// gate once the activation boundary migration has been applied.
	if err := database.CheckNewerSchemaForTest(maxVersion, 22); err == nil {
		t.Fatal("legacy 22-migration binary schema gate accepted schema 23")
	} else if !strings.Contains(err.Error(), "newer than") {
		t.Errorf("legacy schema gate error = %v, want newer-than refusal", err)
	}
}

func TestMigration23DownWorksBeforeActivation(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	provider, err := database.MigrationProviderForTest(ctx, db)
	if err != nil {
		t.Fatalf("MigrationProviderForTest: %v", err)
	}
	if _, err := provider.DownTo(ctx, 22); err != nil {
		t.Fatalf("DownTo 22 before activation: %v", err)
	}
	var roles int64
	if err := db.Raw("SELECT count(*) FROM roles WHERE name = 'GLOBAL_AUDITOR'").Scan(&roles).Error; err != nil {
		t.Fatalf("count global auditor role: %v", err)
	}
	if roles != 0 {
		t.Errorf("GLOBAL_AUDITOR role rows after down = %d, want 0", roles)
	}
	var functionBody string
	if err := db.Raw(
		"SELECT pg_get_functiondef('access_allowed_tags(uuid,text)'::regprocedure)",
	).Scan(&functionBody).Error; err != nil {
		t.Fatalf("read access_allowed_tags after down: %v", err)
	}
	if strings.Contains(functionBody, "GLOBAL_AUDITOR") {
		t.Error("access_allowed_tags still lists GLOBAL_AUDITOR after down")
	}
	if _, err := provider.UpTo(ctx, 23); err != nil {
		t.Fatalf("UpTo 23 after down: %v", err)
	}
	if err := db.Raw(
		"SELECT pg_get_functiondef('access_allowed_tags(uuid,text)'::regprocedure)",
	).Scan(&functionBody).Error; err != nil {
		t.Fatalf("read access_allowed_tags after re-up: %v", err)
	}
	if !strings.Contains(functionBody, "GLOBAL_AUDITOR") {
		t.Error("access_allowed_tags lacks GLOBAL_AUDITOR after re-up")
	}
	var columns int64
	if err := db.Raw(`
		SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'access_policy'
		  AND column_name IN ('activated_at', 'activated_by', 'activation_fingerprint')`).Scan(&columns).Error; err != nil {
		t.Fatalf("count activation columns: %v", err)
	}
	if columns != 3 {
		t.Errorf("activation columns after re-up = %d, want 3", columns)
	}
}

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"gorm.io/gorm"
)

const (
	scopeFixturePassword = "scope fixture password"
	scopeFixtureUsage    = "usage: seed-e2e scope-fixture --action <setup|activate|preview|revoke|restore>"
)

// scopeFixtureResult is the JSON document setup prints for the browser spec.
type scopeFixtureResult struct {
	Cases map[string]CaseRef `json:"cases"`
	Users map[string]string  `json:"users"`
}

type fixtureAlertSeed struct {
	slug             string
	title            string
	detectionID      string
	detectionVersion string
	tags             []string
	unclassified     bool
	legacy           bool
	evidence         bool
}

func runScopeFixture(ctx context.Context, args []string, getenv func(string) string,
	stdout, stderr io.Writer) int {
	flags := newFlagSet("scope-fixture", stderr, scopeFixtureUsage)
	action := flags.String("action", "", "setup, activate, preview, revoke or restore")
	if status, done := parseFlags(flags, args); done {
		return status
	}
	switch *action {
	case "setup", "activate", "preview", "revoke", "restore":
	default:
		flags.Usage()
		return 2
	}
	return runSeedCommand(ctx, getenv, stdout, stderr, func(ctx context.Context, _ config.Config,
		databaseConnection *gorm.DB, _ *slog.Logger) (any, error) {
		return applyScopeFixture(ctx, databaseConnection, *action)
	})
}

func applyScopeFixture(ctx context.Context, database *gorm.DB, action string) (any, error) {
	switch action {
	case "activate":
		state, err := activateScopeFixture(ctx, database)
		if err != nil {
			return nil, err
		}
		return map[string]string{"state": state}, nil
	case "preview":
		state, err := access.CurrentPolicy(ctx, database)
		if err != nil {
			return nil, fmt.Errorf("read access policy: %w", err)
		}
		// Activation is irreversible; inspecting the fixture after activation
		// must not attempt to reopen global access.
		return map[string]string{"state": state.State}, nil
	case "revoke":
		if err := database.WithContext(ctx).Exec(
			"DELETE FROM access_grants WHERE role_name = 'READ_ONLY' AND access_tag = 'identity'",
		).Error; err != nil {
			return nil, fmt.Errorf("revoke identity grants: %w", err)
		}
		return map[string]string{"grants": "revoked"}, nil
	case "restore":
		if err := insertScopeIdentityGrants(ctx, database); err != nil {
			return nil, err
		}
		return map[string]string{"grants": "restored"}, nil
	default:
		return setupScopeFixture(ctx, database)
	}
}

func activateScopeFixture(ctx context.Context, database *gorm.DB) (string, error) {
	state, err := access.CurrentPolicy(ctx, database)
	if err != nil {
		return "", fmt.Errorf("read access policy: %w", err)
	}
	if state.State == access.PolicyStateActive {
		return state.State, nil
	}
	var adminUserID string
	if err := database.WithContext(ctx).Raw(`
		SELECT users.id::text AS id
		FROM users
		JOIN user_roles ON user_roles.user_id = users.id
		WHERE user_roles.role_name = 'ADMIN' AND users.status = 'ACTIVE'
		ORDER BY users.created_at, users.id
		LIMIT 1`).Scan(&adminUserID).Error; err != nil {
		return "", fmt.Errorf("find scope fixture administrator: %w", err)
	}
	if adminUserID == "" {
		return "", fmt.Errorf("scope fixture activation needs an active administrator")
	}
	preview, err := access.LoadPreview(ctx, database)
	if err != nil {
		return "", fmt.Errorf("preview scope fixture policy: %w", err)
	}
	activated, err := access.ActivatePolicy(ctx, database, adminUserID, access.ActivationRequest{
		ExpectedRevision:       preview.State.Revision,
		PreviewFingerprint:     preview.Fingerprint,
		ConfirmAccessLoss:      true,
		ConfirmWritersUpgraded: true,
	})
	if err != nil {
		return "", fmt.Errorf("activate scope fixture policy: %w", err)
	}
	return activated.State, nil
}

func insertScopeIdentityGrants(ctx context.Context, database *gorm.DB) error {
	err := database.WithContext(ctx).Exec(`
		INSERT INTO access_grants (role_name, access_tag, permission)
		VALUES ('READ_ONLY', 'identity', 'case:read'),
		       ('READ_ONLY', 'identity', 'alert:read')
		ON CONFLICT DO NOTHING`).Error
	if err != nil {
		return fmt.Errorf("restore identity grants: %w", err)
	}
	return nil
}

func setupScopeFixture(ctx context.Context, database *gorm.DB) (scopeFixtureResult, error) {
	if err := database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := insertScopeIdentityGrants(ctx, tx); err != nil {
			return err
		}
		if err := tx.WithContext(ctx).Exec(`
			INSERT INTO access_grants (role_name, access_tag, permission)
			VALUES ('ANALYST', 'hr', 'alert:read'),
			       ('ANALYST', 'hr', 'case:read'),
			       ('ANALYST', 'hr', 'case:write'),
			       ('ANALYST', 'hr', 'case:close'),
			       ('ANALYST', 'hr', 'case:merge')
			ON CONFLICT DO NOTHING`).Error; err != nil {
			return fmt.Errorf("seed analyst grants: %w", err)
		}
		return nil
	}); err != nil {
		return scopeFixtureResult{}, err
	}

	users, err := ensureScopeFixtureUsers(ctx, database)
	if err != nil {
		return scopeFixtureResult{}, err
	}
	cases, err := ensureScopeFixtureCases(ctx, database)
	if err != nil {
		return scopeFixtureResult{}, err
	}
	if err := ensureScopeFixtureNewUnclassifiedAlert(ctx, database); err != nil {
		return scopeFixtureResult{}, err
	}
	return scopeFixtureResult{Cases: cases, Users: users}, nil
}

func ensureScopeFixtureNewUnclassifiedAlert(ctx context.Context, database *gorm.DB) error {
	const identityHash = "scope-fixture-historical-new"
	var existing string
	if err := database.WithContext(ctx).Raw(
		"SELECT id::text AS id FROM alerts WHERE identity_hash = ? LIMIT 1", identityHash,
	).Scan(&existing).Error; err != nil {
		return fmt.Errorf("find fixture new unclassified alert: %w", err)
	}
	if existing != "" {
		return nil
	}
	const subject = `{"time":1778493660000,"class_uid":3002,"category_uid":3,"activity_id":1,"type_uid":300201,"severity_id":1,"metadata":{"version":"1.9.0","product":{"vendor_name":"test","name":"test"}},"user":{"name":"scope-fixture"},"dst_endpoint":{"hostname":"scope-host"}}`
	if err := database.WithContext(ctx).Exec(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, coalescing,
		                    first_event_at, last_event_at, evidence_count, occurrence_count,
		                    access_classification, access_tags, access_legacy_snapshot)
		VALUES ('historical-mapping', '1.0.0', ?, 1, '{}'::jsonb, ?::jsonb,
		        'New unclassified historical-version alert', 'HIGH', 'OPEN', false,
		        now() - interval '15 minutes', now() - interval '5 minutes', 1, 1,
		        'UNCLASSIFIED', '[]'::jsonb, false)`,
		identityHash, subject,
	).Error; err != nil {
		return fmt.Errorf("insert fixture new unclassified alert: %w", err)
	}
	return nil
}

func ensureScopeFixtureUsers(ctx context.Context, database *gorm.DB) (map[string]string, error) {
	specs := []struct {
		key   string
		email string
		name  string
		roles []string
	}{
		{"identity", "scope-identity@example.test", "Scope Identity Reader", []string{"READ_ONLY"}},
		{"analyst", "scope-analyst@example.test", "Scope HR Analyst", []string{"ANALYST"}},
		{"both", "scope-both@example.test", "Scope Mixed Reader", []string{"ANALYST", "READ_ONLY"}},
		{"auditor", "scope-auditor@example.test", "Scope Global Auditor", []string{"GLOBAL_AUDITOR"}},
	}
	users := make(map[string]string, len(specs))
	for _, spec := range specs {
		userID, err := ensureScopeFixtureUser(ctx, database, spec.email, spec.name, spec.roles)
		if err != nil {
			return nil, err
		}
		users[spec.key] = userID
	}
	return users, nil
}

func ensureScopeFixtureUser(
	ctx context.Context, database *gorm.DB, email, displayName string, roles []string,
) (string, error) {
	var existing string
	if err := database.WithContext(ctx).Raw(
		"SELECT id::text AS id FROM users WHERE email = ?", email,
	).Scan(&existing).Error; err != nil {
		return "", fmt.Errorf("find fixture user %s: %w", email, err)
	}
	if existing == "" {
		passwordHash, err := auth.HashPassword(ctx, scopeFixturePassword)
		if err != nil {
			return "", fmt.Errorf("hash fixture password: %w", err)
		}
		if err := database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var created string
			if err := tx.Raw(
				"INSERT INTO users (email, display_name, status) VALUES (?, ?, 'ACTIVE') RETURNING id::text AS id",
				email, displayName,
			).Scan(&created).Error; err != nil {
				return fmt.Errorf("insert fixture user %s: %w", email, err)
			}
			if err := tx.Exec(`
				INSERT INTO user_identities (user_id, provider, subject, password_hash)
				VALUES (?, 'local', ?, ?)`, created, created, passwordHash).Error; err != nil {
				return fmt.Errorf("insert fixture identity %s: %w", email, err)
			}
			for _, role := range roles {
				if err := tx.Exec(
					"INSERT INTO user_roles (user_id, role_name) VALUES (?, ?) ON CONFLICT DO NOTHING",
					created, role,
				).Error; err != nil {
					return fmt.Errorf("assign fixture role %s: %w", role, err)
				}
			}
			return nil
		}); err != nil {
			return "", err
		}
		if err := database.WithContext(ctx).Raw(
			"SELECT id::text AS id FROM users WHERE email = ?", email,
		).Scan(&existing).Error; err != nil {
			return "", fmt.Errorf("read fixture user %s: %w", email, err)
		}
		return existing, nil
	}
	for _, role := range roles {
		if err := database.WithContext(ctx).Exec(
			"INSERT INTO user_roles (user_id, role_name) VALUES (?, ?) ON CONFLICT DO NOTHING",
			existing, role,
		).Error; err != nil {
			return "", fmt.Errorf("ensure fixture role %s: %w", role, err)
		}
	}
	return existing, nil
}

func ensureScopeFixtureCases(ctx context.Context, database *gorm.DB) (map[string]CaseRef, error) {
	specs := []fixtureAlertSeed{
		{slug: "identity", title: "Identity only case", tags: []string{"identity"}, evidence: true},
		{slug: "hr", title: "HR only case", tags: []string{"hr"}},
		{slug: "mixed", title: "Restricted mixed case", tags: []string{"hr", "identity"}, evidence: true},
		{slug: "unclassified", title: "Legacy unclassified case", unclassified: true, legacy: true},
		{
			slug: "historical", title: "Historical mapping case",
			detectionID: "historical-mapping", detectionVersion: "1.0.0",
			unclassified: true, legacy: true,
		},
	}
	cases := make(map[string]CaseRef, len(specs))
	for _, spec := range specs {
		reference, err := ensureScopeFixtureCase(ctx, database, spec)
		if err != nil {
			return nil, err
		}
		cases[spec.slug] = reference
	}
	return cases, nil
}

func ensureScopeFixtureCase(
	ctx context.Context, database *gorm.DB, spec fixtureAlertSeed,
) (CaseRef, error) {
	identityHash := "scope-fixture-" + spec.slug
	var existing struct {
		CaseID     string `gorm:"column:case_id"`
		CaseNumber int64  `gorm:"column:case_number"`
	}
	if err := database.WithContext(ctx).Raw(`
		SELECT cases.id::text AS case_id, cases.case_number
		FROM cases
		JOIN case_alerts ON case_alerts.case_id = cases.id
		JOIN alerts ON alerts.id = case_alerts.alert_id
		WHERE alerts.identity_hash = ?
		LIMIT 1`, identityHash).Scan(&existing).Error; err != nil {
		return CaseRef{}, fmt.Errorf("find fixture case %s: %w", spec.slug, err)
	}
	if existing.CaseID != "" {
		return CaseRef{ID: existing.CaseID, Number: existing.CaseNumber}, nil
	}

	classification := "CLASSIFIED"
	encodedTags := "[]"
	if spec.unclassified {
		classification = "UNCLASSIFIED"
	} else {
		normalized, err := access.NormalizeTags(spec.tags)
		if err != nil {
			return CaseRef{}, fmt.Errorf("normalize fixture tags: %w", err)
		}
		raw, err := json.Marshal(normalized)
		if err != nil {
			return CaseRef{}, fmt.Errorf("encode fixture tags: %w", err)
		}
		encodedTags = string(raw)
	}
	const subject = `{"time":1778493660000,"class_uid":3002,"category_uid":3,"activity_id":1,"type_uid":300201,"severity_id":1,"metadata":{"version":"1.9.0","product":{"vendor_name":"test","name":"test"}},"user":{"name":"scope-fixture"},"dst_endpoint":{"hostname":"scope-host"}}`
	detectionID := spec.detectionID
	if detectionID == "" {
		detectionID = "brute-force-then-success"
	}
	detectionVersion := spec.detectionVersion
	if detectionVersion == "" {
		detectionVersion = "1.0.0"
	}

	var result CaseRef
	err := database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var alertID string
		if err := tx.Raw(`
			INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
			                    identity, subject, summary, severity, status, coalescing,
			                    first_event_at, last_event_at, evidence_count, occurrence_count,
			                    access_classification, access_tags, access_legacy_snapshot)
			VALUES (?, ?, ?, 1, '{}'::jsonb, ?::jsonb,
			        ?, 'HIGH', 'OPEN', false, now() - interval '15 minutes',
			        now() - interval '5 minutes', 1, 1, ?, ?::jsonb, ?)
			RETURNING id::text AS id`,
			detectionID, detectionVersion, identityHash, subject, spec.title,
			classification, encodedTags, spec.legacy,
		).Scan(&alertID).Error; err != nil {
			return fmt.Errorf("insert fixture alert %s: %w", spec.slug, err)
		}
		var inserted struct {
			ID     string `gorm:"column:id"`
			Number int64  `gorm:"column:case_number"`
		}
		if err := tx.Raw(`
			INSERT INTO cases (title, status, severity, detection_id,
			                   first_event_at, last_event_at)
			VALUES (?, 'OPEN', 'HIGH', ?,
			        now() - interval '15 minutes', now() - interval '5 minutes')
			RETURNING id::text AS id, case_number`,
			spec.title, detectionID,
		).Scan(&inserted).Error; err != nil {
			return fmt.Errorf("insert fixture case %s: %w", spec.slug, err)
		}
		result = CaseRef{ID: inserted.ID, Number: inserted.Number}
		if err := tx.Exec(
			"INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)", result.ID, alertID,
		).Error; err != nil {
			return fmt.Errorf("link fixture case %s: %w", spec.slug, err)
		}
		if spec.evidence {
			if err := tx.Exec(`
				INSERT INTO alert_evidence (alert_id, source_key_hash, fetcher_instance_id,
				                            source_index, document_id, event_time)
				VALUES (?, decode(md5(?), 'hex'), 'scope-fixture', 'auth', ?, now() - interval '12 minutes')`,
				alertID, "scope-evidence-"+spec.slug, "scope-doc-"+spec.slug,
			).Error; err != nil {
				return fmt.Errorf("insert fixture evidence %s: %w", spec.slug, err)
			}
		}
		if err := tx.Exec(`
			INSERT INTO audit_events (event_name, event_category, event_outcome, actor_type,
			                          target_type, target_id, action, changes)
			VALUES ('simple_siem.case.created', 'CASE', 'SUCCESS', 'SYSTEM',
			        'CASE', ?, 'create', '{}'::jsonb)`, result.ID).Error; err != nil {
			return fmt.Errorf("insert fixture case audit %s: %w", spec.slug, err)
		}
		changes, err := json.Marshal(map[string]string{"alertId": alertID})
		if err != nil {
			return err
		}
		if err := tx.Exec(`
			INSERT INTO audit_events (event_name, event_category, event_outcome, actor_type,
			                          target_type, target_id, action, changes)
			VALUES ('simple_siem.case.alert_added', 'CASE', 'SUCCESS', 'SYSTEM',
			        'CASE', ?, 'add_alert', ?::jsonb)`, result.ID, string(changes)).Error; err != nil {
			return fmt.Errorf("insert fixture alert audit %s: %w", spec.slug, err)
		}
		return nil
	})
	if err != nil {
		return CaseRef{}, err
	}
	return result, nil
}

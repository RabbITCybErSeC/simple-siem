package access_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

func waitForBlockedLock(t *testing.T, database *gorm.DB) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var blocked int64
		if err := database.Raw(`
			SELECT count(*) FROM pg_locks
			JOIN pg_stat_activity ON pg_stat_activity.pid = pg_locks.pid
			WHERE NOT pg_locks.granted
			  AND pg_stat_activity.datname = current_database()`,
		).Scan(&blocked).Error; err != nil {
			t.Fatalf("count blocked locks: %v", err)
		}
		if blocked >= 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no blocked lock appeared within 10 seconds")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func activateForTest(
	t *testing.T, ctx context.Context, databaseConnection *gorm.DB, adminUserID string, request access.ActivationRequest,
) access.PolicyState {
	t.Helper()
	state, err := access.ActivatePolicy(ctx, databaseConnection, adminUserID, request)
	if err != nil {
		t.Fatalf("ActivatePolicy: %v", err)
	}
	return state
}

func previewRequest(t *testing.T, ctx context.Context, databaseConnection *gorm.DB) (access.Preview, access.ActivationRequest) {
	t.Helper()
	preview, err := access.LoadPreview(ctx, databaseConnection)
	if err != nil {
		t.Fatalf("LoadPreview: %v", err)
	}
	if preview.Fingerprint == "" {
		t.Fatal("LoadPreview returned an empty fingerprint")
	}
	return preview, access.ActivationRequest{
		ExpectedRevision:       preview.State.Revision,
		PreviewFingerprint:     preview.Fingerprint,
		ConfirmAccessLoss:      true,
		ConfirmWritersUpgraded: true,
	}
}

func TestHistoricalMappingPreviewCountsExactRulesWithoutWriting(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()

	classifiedCase, _ := insertCase(t, db, "det-a")
	classifiedAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-a", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"identity"},
	})
	linkAlert(t, db, classifiedCase, classifiedAlert)

	legacyCase, _ := insertCase(t, db, "det-b")
	legacyAlert := insertAlert(t, db, alertSeed{DetectionID: "det-b", DetectionVersion: "1.1.0", Legacy: true})
	linkAlert(t, db, legacyCase, legacyAlert)
	legacyCase2, _ := insertCase(t, db, "det-b")
	legacyAlert2 := insertAlert(t, db, alertSeed{DetectionID: "det-b", DetectionVersion: "1.1.0", Legacy: true})
	linkAlert(t, db, legacyCase2, legacyAlert2)
	invalidAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-c", DetectionVersion: "2.0.0", Classification: "INVALID",
	})
	linkAlert(t, db, legacyCase2, invalidAlert)
	unlinkedInvalid := insertAlert(t, db, alertSeed{
		DetectionID: "det-c", DetectionVersion: "2.0.0", Classification: "INVALID",
	})

	beforeState, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy: %v", err)
	}
	var eventsBefore int64
	if err := db.Raw("SELECT count(*) FROM audit_events").Scan(&eventsBefore).Error; err != nil {
		t.Fatalf("count audit events before preview: %v", err)
	}

	invalidRules := []struct {
		name  string
		rules []access.HistoricalMappingRule
		want  error
	}{
		{"invalid detection id", []access.HistoricalMappingRule{{DetectionID: "Bad ID", DetectionVersion: "1.0.0", AccessTags: []string{"identity"}}}, access.ErrInvalidMapping},
		{"missing version", []access.HistoricalMappingRule{{DetectionID: "det-b", AccessTags: []string{"identity"}}}, access.ErrInvalidMapping},
		{"bad version", []access.HistoricalMappingRule{{DetectionID: "det-b", DetectionVersion: "1.1", AccessTags: []string{"identity"}}}, access.ErrInvalidMapping},
		{"empty tags", []access.HistoricalMappingRule{{DetectionID: "det-b", DetectionVersion: "1.1.0"}}, access.ErrInvalidTag},
		{"invalid tag", []access.HistoricalMappingRule{{DetectionID: "det-b", DetectionVersion: "1.1.0", AccessTags: []string{"Identity"}}}, access.ErrInvalidTag},
		{"conflicting duplicate", []access.HistoricalMappingRule{
			{DetectionID: "det-b", DetectionVersion: "1.1.0", AccessTags: []string{"identity"}},
			{DetectionID: "det-b", DetectionVersion: "1.1.0", AccessTags: []string{"hr"}},
		}, access.ErrInvalidMapping},
	}
	for _, test := range invalidRules {
		t.Run(test.name, func(t *testing.T) {
			if _, err := access.LoadHistoricalMappingPreview(ctx, db, test.rules); !errors.Is(err, test.want) {
				t.Errorf("LoadHistoricalMappingPreview error = %v, want %v", err, test.want)
			}
		})
	}

	rules := []access.HistoricalMappingRule{
		{DetectionID: "det-b", DetectionVersion: "1.1.0", AccessTags: []string{"identity", "hr"}},
		{DetectionID: "det-a", DetectionVersion: "1.0.0", AccessTags: []string{"general"}},
	}
	preview, err := access.LoadHistoricalMappingPreview(ctx, db, rules)
	if err != nil {
		t.Fatalf("LoadHistoricalMappingPreview: %v", err)
	}
	if preview.Revision != beforeState.Revision {
		t.Errorf("mapping preview revision = %d, want %d", preview.Revision, beforeState.Revision)
	}
	if len(preview.Rules) != 2 {
		t.Fatalf("mapping preview rules = %+v, want 2", preview.Rules)
	}
	byKey := map[string]access.HistoricalMappingEntry{}
	for _, entry := range preview.Rules {
		byKey[entry.DetectionID+"@"+entry.DetectionVersion] = entry
	}
	legacyEntry := byKey["det-b@1.1.0"]
	if legacyEntry.UnresolvedAlerts != 2 || legacyEntry.UnresolvedCases != 2 {
		t.Errorf("det-b preview = %+v, want 2 alerts and 2 cases", legacyEntry)
	}
	if tags := legacyEntry.AccessTags; len(tags) != 2 || tags[0] != "hr" || tags[1] != "identity" {
		t.Errorf("det-b tags = %v, want [hr identity]", tags)
	}
	classifiedEntry := byKey["det-a@1.0.0"]
	if classifiedEntry.UnresolvedAlerts != 0 || classifiedEntry.UnresolvedCases != 0 {
		t.Errorf("det-a preview = %+v, want no unresolved records", classifiedEntry)
	}
	if preview.UncoveredAlerts != 2 {
		t.Errorf("uncovered alerts = %d, want 2 (both det-c invalid alerts)", preview.UncoveredAlerts)
	}
	if preview.ResolvableCases != 1 {
		t.Errorf("resolvable cases = %d, want 1 (only the det-b case without det-c)", preview.ResolvableCases)
	}
	if preview.RemainingUnresolvedCases != 1 {
		t.Errorf("remaining unresolved cases = %d, want 1 (case linked to det-c)", preview.RemainingUnresolvedCases)
	}

	for _, alertID := range []string{legacyAlert, legacyAlert2, invalidAlert, unlinkedInvalid} {
		snapshot := loadAlertSnapshot(t, db, alertID)
		if snapshot.Classification != string(access.ClassificationUnclassified) &&
			snapshot.Classification != string(access.ClassificationInvalid) {
			t.Errorf("mapping preview rewrote alert %s to %+v", alertID, snapshot)
		}
	}
	afterState, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy after preview: %v", err)
	}
	if afterState.State != access.PolicyStatePreview || afterState.Revision != beforeState.Revision {
		t.Errorf("mapping preview changed policy to %+v, want PREVIEW revision %d",
			afterState, beforeState.Revision)
	}
	var eventsAfter int64
	if err := db.Raw("SELECT count(*) FROM audit_events").Scan(&eventsAfter).Error; err != nil {
		t.Fatalf("count audit events after preview: %v", err)
	}
	if eventsAfter != eventsBefore {
		t.Errorf("mapping preview wrote %d audit events, want %d", eventsAfter-eventsBefore, 0)
	}
}

func TestActivationRequiresFreshMatchingPreviewConfirmationsAndAdmin(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminUserID := insertUser(t, db, "activation-admin@example.com", "ADMIN")
	insertUser(t, db, "activation-reader@example.com", "READ_ONLY")
	legacyCase, _ := insertCase(t, db, "det-legacy")
	legacyAlert := insertAlert(t, db, alertSeed{DetectionID: "det-legacy", DetectionVersion: "1.0.0", Legacy: true})
	linkAlert(t, db, legacyCase, legacyAlert)

	_, err := access.ReplaceGrants(ctx, db, adminUserID, 1, []access.Grant{
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionCaseRead},
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionAlertRead},
	})
	if err != nil {
		t.Fatalf("ReplaceGrants: %v", err)
	}
	preview, request := previewRequest(t, ctx, db)

	if _, err := access.ActivatePolicy(ctx, db, "not-a-uuid", request); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("ActivatePolicy with unknown actor = %v, want ErrForbidden", err)
	}
	nonAdminID := insertUser(t, db, "activation-nonadmin@example.com", "ANALYST")
	if _, err := access.ActivatePolicy(ctx, db, nonAdminID, request); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("ActivatePolicy with non-admin = %v, want ErrForbidden", err)
	}
	missingLoss := request
	missingLoss.ConfirmAccessLoss = false
	if _, err := access.ActivatePolicy(ctx, db, adminUserID, missingLoss); !errors.Is(err, access.ErrConfirmationsRequired) {
		t.Errorf("ActivatePolicy without access-loss confirmation = %v, want ErrConfirmationsRequired", err)
	}
	missingWriters := request
	missingWriters.ConfirmWritersUpgraded = false
	if _, err := access.ActivatePolicy(ctx, db, adminUserID, missingWriters); !errors.Is(err, access.ErrConfirmationsRequired) {
		t.Errorf("ActivatePolicy without writer confirmation = %v, want ErrConfirmationsRequired", err)
	}
	if state, err := access.CurrentPolicy(ctx, db); err != nil || state.State != access.PolicyStatePreview {
		t.Fatalf("policy after refused activations = %+v (%v), want PREVIEW", state, err)
	}

	// A role change after the preview changes the access-loss set without
	// bumping the policy revision; the bound preview fingerprint must reject it.
	newReaderID := insertUser(t, db, "late-reader@example.com", "READ_ONLY")
	staleRequest := request
	if _, err := access.ActivatePolicy(ctx, db, adminUserID, staleRequest); !errors.Is(err, access.ErrPreviewStale) {
		t.Errorf("ActivatePolicy with stale preview fingerprint = %v, want ErrPreviewStale", err)
	}
	if state, err := access.CurrentPolicy(ctx, db); err != nil || state.State != access.PolicyStatePreview {
		t.Fatalf("policy after stale preview = %+v (%v), want PREVIEW", state, err)
	}

	freshPreview, freshRequest := previewRequest(t, ctx, db)
	if freshPreview.Fingerprint == preview.Fingerprint {
		t.Error("preview fingerprint did not change after a role change changed affected accounts")
	}
	if len(freshPreview.AffectedAccounts) < 2 {
		t.Fatalf("affected accounts = %+v, want at least the original and late readers", freshPreview.AffectedAccounts)
	}
	state := activateForTest(t, ctx, db, adminUserID, freshRequest)
	if state.State != access.PolicyStateActive || state.Revision != freshPreview.State.Revision+1 {
		t.Errorf("activated policy = %+v, want ACTIVE revision %d", state, freshPreview.State.Revision+1)
	}
	if state.UpdatedBy == nil || *state.UpdatedBy != adminUserID ||
		state.ActivatedBy == nil || *state.ActivatedBy != adminUserID ||
		state.ActivatedAt == nil || state.ActivationFingerprint == nil ||
		*state.ActivationFingerprint != freshPreview.Fingerprint {
		t.Errorf("activated policy metadata = %+v, want actor, preview fingerprint and timestamp", state)
	}
	scope, err := access.LoadScope(ctx, db, newReaderID)
	if err != nil {
		t.Fatalf("LoadScope after activation: %v", err)
	}
	if !scope.Active() {
		t.Error("LoadScope Active() = false after activation")
	}
	if _, err := access.ActivatePolicy(ctx, db, adminUserID, freshRequest); !errors.Is(err, access.ErrPolicyAlreadyActive) {
		t.Errorf("second ActivatePolicy = %v, want ErrPolicyAlreadyActive", err)
	}

	events, _, err := audit.List(ctx, db, audit.Filter{EventName: "simple_siem.access.policy_activated"}, 1, 20)
	if err != nil {
		t.Fatalf("list activation audit: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("activation audit events = %d, want 1", len(events))
	}
	if events[0].ActorID == nil || *events[0].ActorID != adminUserID ||
		events[0].Action != "activate_policy" || events[0].TargetType != "ACCESS_POLICY" ||
		events[0].Changes["previewRevision"] != float64(freshPreview.State.Revision) {
		t.Errorf("activation audit = %+v, want actor %s action activate_policy", events[0], adminUserID)
	}
}

func TestActivationRefusesUnauthorizedActorsBeforeCheckingPolicyState(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminUserID := insertUser(t, db, "precheck-admin@example.com", "ADMIN")
	nonAdminID := insertUser(t, db, "precheck-nonadmin@example.com", "ANALYST")
	disabledAdminID := insertUser(t, db, "precheck-disabled-admin@example.com", "ADMIN")
	if err := db.Exec(
		"UPDATE users SET status = 'DISABLED' WHERE id = ?", disabledAdminID,
	).Error; err != nil {
		t.Fatalf("disable admin: %v", err)
	}
	_, request := previewRequest(t, ctx, db)

	wrongRevision := request
	wrongRevision.ExpectedRevision += 99
	missingLoss := request
	missingLoss.ConfirmAccessLoss = false
	missingWriters := request
	missingWriters.ConfirmWritersUpgraded = false

	for _, testCase := range []struct {
		name   string
		actor  string
		change access.ActivationRequest
	}{
		{"non-admin wrong revision", nonAdminID, wrongRevision},
		{"non-admin missing access-loss confirmation", nonAdminID, missingLoss},
		{"non-admin missing writer confirmation", nonAdminID, missingWriters},
		{"non-admin matching preview", nonAdminID, request},
		{"disabled admin matching preview", disabledAdminID, request},
		{"disabled admin wrong revision", disabledAdminID, wrongRevision},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := access.ActivatePolicy(ctx, db, testCase.actor, testCase.change); !errors.Is(err, access.ErrForbidden) {
				t.Errorf("ActivatePolicy = %v, want ErrForbidden", err)
			}
		})
	}
	if state, err := access.CurrentPolicy(ctx, db); err != nil || state.State != access.PolicyStatePreview {
		t.Fatalf("policy after refused activations = %+v (%v), want PREVIEW", state, err)
	}

	activateForTest(t, ctx, db, adminUserID, request)
	if _, err := access.ActivatePolicy(ctx, db, nonAdminID, request); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("ActivatePolicy by non-admin after activation = %v, want ErrForbidden", err)
	}
}

func TestActivationDoesNotLockUserWritesBeforeAuthorization(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	insertUser(t, db, "lock-admin@example.com", "ADMIN")
	nonAdminID := insertUser(t, db, "lock-nonadmin@example.com", "ANALYST")
	_, request := previewRequest(t, ctx, db)

	pending := db.Begin()
	if pending.Error != nil {
		t.Fatalf("begin user write: %v", pending.Error)
	}
	if err := pending.Exec(`
		INSERT INTO users (email, display_name, status)
		VALUES ('lock-pending@example.com', 'Pending User', 'ACTIVE')`).Error; err != nil {
		pending.Rollback()
		t.Fatalf("insert pending user: %v", err)
	}
	activated := make(chan error, 1)
	go func() {
		_, err := access.ActivatePolicy(ctx, db, nonAdminID, request)
		activated <- err
	}()

	var err error
	select {
	case err = <-activated:
	case <-time.After(2 * time.Second):
		pending.Rollback()
		err = <-activated
		t.Fatalf("ActivatePolicy as non-admin blocked behind a user write (returned %v after rollback), want immediate ErrForbidden", err)
	}
	if rollbackErr := pending.Rollback().Error; rollbackErr != nil {
		t.Fatalf("rollback pending user write: %v", rollbackErr)
	}
	if !errors.Is(err, access.ErrForbidden) {
		t.Errorf("ActivatePolicy as non-admin = %v, want ErrForbidden", err)
	}
}

func TestActivationRejectsStaleRevisionAndConcurrentActivation(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminUserID := insertUser(t, db, "race-admin@example.com", "ADMIN")
	insertUser(t, db, "race-reader@example.com", "READ_ONLY")
	_, request := previewRequest(t, ctx, db)

	if _, err := access.ReplaceGrants(ctx, db, adminUserID, request.ExpectedRevision, []access.Grant{
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionCaseRead},
	}); err != nil {
		t.Fatalf("ReplaceGrants after preview: %v", err)
	}
	if _, err := access.ActivatePolicy(ctx, db, adminUserID, request); !errors.Is(err, access.ErrRevisionConflict) {
		t.Errorf("ActivatePolicy with stale revision = %v, want ErrRevisionConflict", err)
	}

	_, request = previewRequest(t, ctx, db)
	start := make(chan struct{})
	var wait sync.WaitGroup
	errorsByCall := make([]error, 2)
	states := make([]access.PolicyState, 2)
	for index := range errorsByCall {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			<-start
			states[index], errorsByCall[index] = access.ActivatePolicy(ctx, db, adminUserID, request)
		}(index)
	}
	close(start)
	wait.Wait()

	succeeded := 0
	for index, err := range errorsByCall {
		if err == nil {
			succeeded++
			if states[index].State != access.PolicyStateActive {
				t.Errorf("successful activation state = %+v, want ACTIVE", states[index])
			}
			continue
		}
		if !errors.Is(err, access.ErrPolicyAlreadyActive) && !errors.Is(err, access.ErrRevisionConflict) {
			t.Errorf("concurrent activation %d error = %v, want already-active or revision conflict", index, err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("concurrent activation successes = %d, want 1", succeeded)
	}
	finalState, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy: %v", err)
	}
	if finalState.State != access.PolicyStateActive || finalState.Revision != request.ExpectedRevision+1 {
		t.Errorf("final policy = %+v, want ACTIVE revision %d", finalState, request.ExpectedRevision+1)
	}
	events, _, err := audit.List(ctx, db, audit.Filter{EventName: "simple_siem.access.policy_activated"}, 1, 20)
	if err != nil {
		t.Fatalf("list activation audit: %v", err)
	}
	if len(events) != 1 {
		t.Errorf("activation audit events after race = %d, want 1", len(events))
	}
}

func TestActivationSerializesWithConcurrentRoleAssignment(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminUserID := insertUser(t, db, "race-role-admin@example.com", "ADMIN")
	legacyCase, _ := insertCase(t, db, "det-legacy")
	legacyAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-legacy", DetectionVersion: "1.0.0", Legacy: true,
	})
	linkAlert(t, db, legacyCase, legacyAlert)
	_, request := previewRequest(t, ctx, db)

	pending := db.Begin()
	if pending.Error != nil {
		t.Fatalf("begin role assignment: %v", pending.Error)
	}
	if err := pending.Exec(`
		INSERT INTO users (email, display_name, status)
		VALUES ('late-role-reader@example.com', 'Late Role Reader', 'ACTIVE')`).Error; err != nil {
		pending.Rollback()
		t.Fatalf("insert late reader: %v", err)
	}
	if err := pending.Exec(`
		INSERT INTO user_roles (user_id, role_name)
		SELECT id, 'READ_ONLY' FROM users WHERE email = 'late-role-reader@example.com'`).Error; err != nil {
		pending.Rollback()
		t.Fatalf("assign late reader role: %v", err)
	}

	activated := make(chan error, 1)
	go func() {
		_, err := access.ActivatePolicy(ctx, db, adminUserID, request)
		activated <- err
	}()
	waitForBlockedLock(t, db)
	if err := pending.Commit().Error; err != nil {
		t.Fatalf("commit late role assignment: %v", err)
	}

	select {
	case err := <-activated:
		if !errors.Is(err, access.ErrPreviewStale) {
			t.Fatalf("concurrent activation error = %v, want ErrPreviewStale", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("activation did not finish after the role assignment committed")
	}
	state, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy: %v", err)
	}
	if state.State != access.PolicyStatePreview {
		t.Errorf("policy after stale concurrent activation = %+v, want PREVIEW", state)
	}
}

func TestActivationRollsBackWhenAuditFails(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminUserID := insertUser(t, db, "audit-fail-admin@example.com", "ADMIN")
	insertUser(t, db, "audit-fail-reader@example.com", "READ_ONLY")
	_, request := previewRequest(t, ctx, db)

	if err := db.Exec(`
		CREATE FUNCTION fail_policy_activation_audit() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = 'simple_siem.access.policy_activated' THEN
				RAISE EXCEPTION 'audit unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create audit failure function: %v", err)
	}
	if err := db.Exec(`
		CREATE TRIGGER fail_policy_activation_audit_trigger BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_policy_activation_audit()`).Error; err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}

	if _, err := access.ActivatePolicy(ctx, db, adminUserID, request); err == nil {
		t.Fatal("ActivatePolicy succeeded while audit insert failed")
	}
	state, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy after audit failure: %v", err)
	}
	if state.State != access.PolicyStatePreview || state.Revision != request.ExpectedRevision ||
		state.ActivatedAt != nil || state.ActivationFingerprint != nil {
		t.Errorf("policy after audit failure = %+v, want unchanged PREVIEW", state)
	}
	var activationEvents int64
	if err := db.Raw(
		"SELECT count(*) FROM audit_events WHERE event_name = 'simple_siem.access.policy_activated'",
	).Scan(&activationEvents).Error; err != nil {
		t.Fatalf("count activation events: %v", err)
	}
	if activationEvents != 0 {
		t.Errorf("activation audit events = %d, want 0", activationEvents)
	}
}

func TestActivationIsIrreversibleAtTheDatabaseBoundary(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminUserID := insertUser(t, db, "rollback-admin@example.com", "ADMIN")
	_, request := previewRequest(t, ctx, db)
	activateForTest(t, ctx, db, adminUserID, request)

	if err := db.Exec("UPDATE access_policy SET state = 'PREVIEW' WHERE id").Error; err == nil {
		t.Fatal("activated policy was changed back to PREVIEW")
	} else if !strings.Contains(strings.ToLower(err.Error()), "activation") &&
		!strings.Contains(strings.ToLower(err.Error()), "irreversible") {
		t.Errorf("policy reversal error = %v, want irreversible activation guard", err)
	}
	if err := db.Exec("DELETE FROM access_policy WHERE id").Error; err == nil {
		t.Fatal("activated policy row was deleted")
	}
	if err := db.Exec("TRUNCATE access_policy").Error; err == nil {
		t.Fatal("activated policy table was truncated")
	}
	state, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy after refused reversal: %v", err)
	}
	if state.State != access.PolicyStateActive {
		t.Errorf("policy after refused reversal = %+v, want still ACTIVE", state)
	}
}

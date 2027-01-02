package access_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
)

const historicalMappingAuditEvent = "simple_siem.access.historical_mapping_classified"

func TestApplyHistoricalMappingClassifiesOnlyEligibleHistoricalAlerts(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, db, "mapping-admin@example.com", "ADMIN")
	analystID := insertUser(t, db, "mapping-analyst@example.com", "ANALYST")

	histCase, _ := insertCase(t, db, "det-hist")
	histAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-hist", DetectionVersion: "1.0.0", Legacy: true,
	})
	linkAlert(t, db, histCase, histAlert)

	newCase, _ := insertCase(t, db, "det-hist")
	newAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-hist", DetectionVersion: "1.0.0",
	})
	linkAlert(t, db, newCase, newAlert)

	taggedCase, _ := insertCase(t, db, "det-hist")
	taggedAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-hist", DetectionVersion: "1.0.0", Legacy: true,
		Classification: "UNCLASSIFIED", Tags: []string{"identity"},
	})
	linkAlert(t, db, taggedCase, taggedAlert)
	invalidAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-hist", DetectionVersion: "1.0.0", Legacy: true,
		Classification: "INVALID",
	})
	malformedAlert := insertAlert(t, db, alertSeed{
		DetectionID: "Bad ID", DetectionVersion: "1.0", Legacy: true,
	})

	rules := []access.HistoricalMappingRule{
		{DetectionID: "det-hist", DetectionVersion: "1.0.0", AccessTags: []string{"identity", "hr"}},
	}
	stateBefore, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy: %v", err)
	}
	var auditBefore int64
	if err := db.Raw("SELECT count(*) FROM audit_events").Scan(&auditBefore).Error; err != nil {
		t.Fatalf("count audit before: %v", err)
	}
	var grantsBefore int64
	if err := db.Raw("SELECT count(*) FROM access_grants").Scan(&grantsBefore).Error; err != nil {
		t.Fatalf("count grants before: %v", err)
	}
	activationBefore, err := access.LoadPreview(ctx, db)
	if err != nil {
		t.Fatalf("LoadPreview before: %v", err)
	}

	preview, err := access.LoadHistoricalMappingPreview(ctx, db, rules)
	if err != nil {
		t.Fatalf("LoadHistoricalMappingPreview: %v", err)
	}
	if preview.State != access.PolicyStatePreview || preview.Revision != stateBefore.Revision ||
		preview.Fingerprint == "" {
		t.Errorf("preview binding = state %q revision %d fingerprint %q, want PREVIEW revision %d",
			preview.State, preview.Revision, preview.Fingerprint, stateBefore.Revision)
	}
	if len(preview.Rules) != 1 {
		t.Fatalf("preview rules = %+v, want 1", preview.Rules)
	}
	entry := preview.Rules[0]
	if entry.UnresolvedAlerts != 1 || entry.UnresolvedCases != 1 || entry.ExcludedAlerts != 3 ||
		!slices.Equal(entry.AccessTags, []string{"hr", "identity"}) {
		t.Errorf("preview entry = %+v, want 1 eligible alert/case, 3 excluded, canonical tags", entry)
	}
	if preview.UncoveredAlerts != 4 || preview.ResolvableCases != 1 ||
		preview.RemainingUnresolvedCases != 2 {
		t.Errorf("preview totals = %+v, want 4 uncovered, 1 resolvable, 2 remaining",
			preview)
	}
	if snapshot := loadAlertSnapshot(t, db, histAlert); snapshot.Classification != "UNCLASSIFIED" {
		t.Errorf("preview rewrote historical alert = %+v", snapshot)
	}
	var auditAfterPreview int64
	if err := db.Raw("SELECT count(*) FROM audit_events").Scan(&auditAfterPreview).Error; err != nil {
		t.Fatalf("count audit after preview: %v", err)
	}
	if auditAfterPreview != auditBefore {
		t.Errorf("preview wrote %d audit events, want 0", auditAfterPreview-auditBefore)
	}

	request := access.HistoricalMappingApplyRequest{
		ExpectedRevision:      preview.Revision,
		PreviewFingerprint:    preview.Fingerprint,
		Rules:                 rules,
		ConfirmClassification: true,
	}
	missingConfirmation := request
	missingConfirmation.ConfirmClassification = false
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, missingConfirmation); !errors.Is(err, access.ErrMappingConfirmation) {
		t.Errorf("ApplyHistoricalMapping without confirmation = %v, want ErrMappingConfirmation", err)
	}
	wrongRevision := request
	wrongRevision.ExpectedRevision++
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, wrongRevision); !errors.Is(err, access.ErrRevisionConflict) {
		t.Errorf("ApplyHistoricalMapping with wrong revision = %v, want ErrRevisionConflict", err)
	}
	wrongFingerprint := request
	wrongFingerprint.PreviewFingerprint = strings.Repeat("a", 64)
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, wrongFingerprint); !errors.Is(err, access.ErrPreviewStale) {
		t.Errorf("ApplyHistoricalMapping with wrong fingerprint = %v, want ErrPreviewStale", err)
	}
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: analystID}, request); !errors.Is(err, access.ErrForbidden) {
		t.Errorf("ApplyHistoricalMapping by non-admin = %v, want ErrForbidden", err)
	}
	unmatchedRules := []access.HistoricalMappingRule{
		{DetectionID: "det-missing", DetectionVersion: "9.9.9", AccessTags: []string{"identity"}},
	}
	unmatchedPreview, err := access.LoadHistoricalMappingPreview(ctx, db, unmatchedRules)
	if err != nil {
		t.Fatalf("LoadHistoricalMappingPreview(unmatched): %v", err)
	}
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID},
		access.HistoricalMappingApplyRequest{
			ExpectedRevision:      unmatchedPreview.Revision,
			PreviewFingerprint:    unmatchedPreview.Fingerprint,
			Rules:                 unmatchedRules,
			ConfirmClassification: true,
		}); !errors.Is(err, access.ErrNoEligibleMapping) {
		t.Errorf("ApplyHistoricalMapping with no matching version = %v, want ErrNoEligibleMapping", err)
	}
	if snapshot := loadAlertSnapshot(t, db, histAlert); snapshot.Classification != "UNCLASSIFIED" {
		t.Errorf("refused mappings changed historical alert = %+v", snapshot)
	}

	result, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, request)
	if err != nil {
		t.Fatalf("ApplyHistoricalMapping: %v", err)
	}
	if result.Replayed || result.ClassifiedAlerts != 1 || len(result.Rules) != 1 ||
		result.Rules[0].ClassifiedAlerts != 1 ||
		!slices.Equal(result.Rules[0].AccessTags, []string{"hr", "identity"}) {
		t.Errorf("apply result = %+v, want one classified alert with canonical tags", result)
	}
	classified := loadAlertSnapshot(t, db, histAlert)
	if classified.Classification != "CLASSIFIED" || !slices.Equal(classified.Tags, []string{"hr", "identity"}) {
		t.Errorf("historical alert after apply = %+v, want CLASSIFIED [hr identity]", classified)
	}
	for _, unchanged := range []struct {
		name    string
		alertID string
		want    storedRequirement
	}{
		{"new unclassified", newAlert, storedRequirement{Classification: "UNCLASSIFIED", Tags: []string{}}},
		{"already tagged", taggedAlert, storedRequirement{Classification: "UNCLASSIFIED", Tags: []string{"identity"}}},
		{"invalid", invalidAlert, storedRequirement{Classification: "INVALID", Tags: []string{}}},
		{"malformed", malformedAlert, storedRequirement{Classification: "UNCLASSIFIED", Tags: []string{}}},
	} {
		got := loadAlertSnapshot(t, db, unchanged.alertID)
		if got.Classification != unchanged.want.Classification || !slices.Equal(got.Tags, unchanged.want.Tags) {
			t.Errorf("%s alert after apply = %+v, want %+v", unchanged.name, got, unchanged.want)
		}
	}
	stateAfter, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy after apply: %v", err)
	}
	if stateAfter.State != access.PolicyStatePreview || stateAfter.Revision != stateBefore.Revision {
		t.Errorf("policy after mapping apply = %+v, want PREVIEW revision %d", stateAfter, stateBefore.Revision)
	}
	var grantsAfter int64
	if err := db.Raw("SELECT count(*) FROM access_grants").Scan(&grantsAfter).Error; err != nil {
		t.Fatalf("count grants after: %v", err)
	}
	if grantsAfter != grantsBefore {
		t.Errorf("mapping apply changed grants from %d to %d", grantsBefore, grantsAfter)
	}
	scope, err := access.LoadScope(ctx, db, adminID)
	if err != nil {
		t.Fatalf("LoadScope after apply: %v", err)
	}
	if scope.Active() {
		t.Error("mapping apply activated scoped enforcement")
	}
	activationAfter, err := access.LoadPreview(ctx, db)
	if err != nil {
		t.Fatalf("LoadPreview after: %v", err)
	}
	if activationAfter.Fingerprint == activationBefore.Fingerprint ||
		activationAfter.UnresolvedAlerts != activationBefore.UnresolvedAlerts-1 {
		t.Errorf("activation preview after apply = unresolved %d fingerprint %q, want %d unresolved and new fingerprint",
			activationAfter.UnresolvedAlerts, activationAfter.Fingerprint,
			activationBefore.UnresolvedAlerts-1)
	}
	if _, err := access.ActivatePolicy(ctx, db, adminID, access.ActivationRequest{
		ExpectedRevision:       stateBefore.Revision,
		PreviewFingerprint:     activationBefore.Fingerprint,
		ConfirmAccessLoss:      true,
		ConfirmWritersUpgraded: true,
	}); !errors.Is(err, access.ErrPreviewStale) {
		t.Errorf("activation with pre-classification preview = %v, want ErrPreviewStale", err)
	}
	events, _, err := audit.List(ctx, db, audit.Filter{EventName: historicalMappingAuditEvent}, 1, 20)
	if err != nil {
		t.Fatalf("list historical mapping audit: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("historical mapping audit events = %d, want 1", len(events))
	}
	event := events[0]
	if event.ActorID == nil || *event.ActorID != adminID ||
		event.Action != "classify_historical_alerts" ||
		event.TargetType != "ACCESS_POLICY" ||
		event.Changes["classifiedAlerts"] != float64(1) ||
		event.Changes["previewFingerprint"] != preview.Fingerprint {
		t.Errorf("historical mapping audit = %+v", event)
	}
	if count := countRows(t, db, "access_historical_mapping_applications", "true"); count != 1 {
		t.Errorf("mapping applications = %d, want 1", count)
	}
	if count := countRows(t, db, "access_historical_mapping_targets", "true"); count != 1 {
		t.Errorf("mapping targets = %d, want 1", count)
	}

	replay, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, request)
	if err != nil {
		t.Fatalf("replayed ApplyHistoricalMapping: %v", err)
	}
	if !replay.Replayed || replay.ClassifiedAlerts != 1 {
		t.Errorf("replay result = %+v, want Replayed with one classified alert", replay)
	}
	var auditAfterReplay int64
	if err := db.Raw("SELECT count(*) FROM audit_events WHERE event_name = ?", historicalMappingAuditEvent).
		Scan(&auditAfterReplay).Error; err != nil {
		t.Fatalf("count audit after replay: %v", err)
	}
	if auditAfterReplay != 1 {
		t.Errorf("replay wrote %d extra audit events, want 0", auditAfterReplay-1)
	}
	if err := db.Exec("UPDATE alerts SET version = version + 1 WHERE id = ?", histAlert).Error; err != nil {
		t.Fatalf("simulate target change after apply: %v", err)
	}
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, request); !errors.Is(err, access.ErrPreviewStale) {
		t.Errorf("replay after target changed = %v, want ErrPreviewStale", err)
	}
}

func TestApplyHistoricalMappingRefusesActivePolicy(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, db, "mapping-active-admin@example.com", "ADMIN")
	insertAlert(t, db, alertSeed{DetectionID: "det-active", DetectionVersion: "1.0.0", Legacy: true})
	preview, err := access.LoadHistoricalMappingPreview(ctx, db, []access.HistoricalMappingRule{
		{DetectionID: "det-active", DetectionVersion: "1.0.0", AccessTags: []string{"identity"}},
	})
	if err != nil {
		t.Fatalf("LoadHistoricalMappingPreview: %v", err)
	}
	activation, err := access.LoadPreview(ctx, db)
	if err != nil {
		t.Fatalf("LoadPreview: %v", err)
	}
	if _, err := access.ActivatePolicy(ctx, db, adminID, access.ActivationRequest{
		ExpectedRevision:       activation.State.Revision,
		PreviewFingerprint:     activation.Fingerprint,
		ConfirmAccessLoss:      true,
		ConfirmWritersUpgraded: true,
	}); err != nil {
		t.Fatalf("ActivatePolicy: %v", err)
	}
	request := access.HistoricalMappingApplyRequest{
		ExpectedRevision:      preview.Revision,
		PreviewFingerprint:    preview.Fingerprint,
		Rules:                 []access.HistoricalMappingRule{{DetectionID: "det-active", DetectionVersion: "1.0.0", AccessTags: []string{"identity"}}},
		ConfirmClassification: true,
	}
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, request); !errors.Is(err, access.ErrClassificationPreview) {
		t.Errorf("ApplyHistoricalMapping in ACTIVE = %v, want ErrClassificationPreview", err)
	}
}

func TestAlertSnapshotGuardRejectsOrdinaryClassificationAndMarkerWrites(t *testing.T) {
	db := databasetest.New(t)
	histAlert := insertAlert(t, db, alertSeed{DetectionID: "det-guard", DetectionVersion: "1.0.0", Legacy: true})
	if err := db.Exec(
		"UPDATE alerts SET access_classification = 'CLASSIFIED', access_tags = '[\"identity\"]'::jsonb WHERE id = ?",
		histAlert,
	).Error; err == nil {
		t.Fatal("direct classification of a historical alert succeeded")
	} else if !strings.Contains(err.Error(), "unresolved alert access classification cannot change") {
		t.Errorf("direct classification error = %v, want snapshot guard", err)
	}
	if err := db.Exec(
		"UPDATE alerts SET access_legacy_snapshot = false WHERE id = ?", histAlert,
	).Error; err == nil {
		t.Fatal("direct update cleared the historical marker")
	}
	newAlert := insertAlert(t, db, alertSeed{DetectionID: "det-guard", DetectionVersion: "1.0.0"})
	if err := db.Exec(
		"UPDATE alerts SET access_legacy_snapshot = true WHERE id = ?", newAlert,
	).Error; err == nil {
		t.Fatal("direct update marked a new alert historical")
	}
	if err := db.Exec(
		"UPDATE alerts SET access_classification = 'INVALID' WHERE id = ?", histAlert,
	).Error; err == nil {
		t.Fatal("direct tightening to INVALID succeeded; want guard to forbid unresolved classification changes")
	}

	var applicationID string
	if err := db.Raw(`
		INSERT INTO access_historical_mapping_applications
			(request_fingerprint, rules, preview_revision, classified_alerts)
		VALUES (?, '[]'::jsonb, 1, 1)
		RETURNING id::text AS id`, strings.Repeat("b", 64)).Scan(&applicationID).Error; err != nil {
		t.Fatalf("insert mismatch application: %v", err)
	}
	if err := db.Exec(`
		INSERT INTO access_historical_mapping_targets
			(application_id, alert_id, previous_classification, previous_tags,
			 new_classification, new_tags)
		VALUES (?, ?, 'UNCLASSIFIED', '[]'::jsonb, 'CLASSIFIED', '["hr"]'::jsonb)`,
		applicationID, histAlert).Error; err != nil {
		t.Fatalf("insert mismatch target: %v", err)
	}
	if err := db.Exec(
		"UPDATE alerts SET access_classification = 'CLASSIFIED', access_tags = '[\"identity\"]'::jsonb WHERE id = ?",
		histAlert,
	).Error; err == nil {
		t.Fatal("direct classification with mismatched ledger tags succeeded")
	}
	if err := db.Exec("UPDATE alerts SET access_tags = '[\"identity\"]'::jsonb WHERE id = ?", histAlert).Error; err != nil {
		t.Fatalf("allowed tag addition failed: %v", err)
	}
}

func TestApplyHistoricalMappingRollsBackOnAuditFailure(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, db, "mapping-rollback-admin@example.com", "ADMIN")
	histAlert := insertAlert(t, db, alertSeed{DetectionID: "det-rollback", DetectionVersion: "1.0.0", Legacy: true})
	rules := []access.HistoricalMappingRule{
		{DetectionID: "det-rollback", DetectionVersion: "1.0.0", AccessTags: []string{"identity"}},
	}
	preview, err := access.LoadHistoricalMappingPreview(ctx, db, rules)
	if err != nil {
		t.Fatalf("LoadHistoricalMappingPreview: %v", err)
	}
	if err := db.Exec(`
		CREATE FUNCTION fail_historical_mapping_audit() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = '` + historicalMappingAuditEvent + `' THEN
				RAISE EXCEPTION 'mapping audit unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create audit failure function: %v", err)
	}
	if err := db.Exec(`
		CREATE TRIGGER fail_historical_mapping_audit_trigger BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_historical_mapping_audit()`).Error; err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, access.HistoricalMappingApplyRequest{
		ExpectedRevision:      preview.Revision,
		PreviewFingerprint:    preview.Fingerprint,
		Rules:                 rules,
		ConfirmClassification: true,
	}); !errors.Is(err, access.ErrPolicyAuditUnavailable) {
		t.Errorf("ApplyHistoricalMapping with audit failure = %v, want ErrPolicyAuditUnavailable", err)
	}
	snapshot := loadAlertSnapshot(t, db, histAlert)
	if snapshot.Classification != "UNCLASSIFIED" || len(snapshot.Tags) != 0 {
		t.Errorf("alert after audit failure = %+v, want unchanged UNCLASSIFIED []", snapshot)
	}
	if count := countRows(t, db, "access_historical_mapping_applications", "true"); count != 0 {
		t.Errorf("mapping applications after audit failure = %d, want 0", count)
	}
	if count := countRows(t, db, "access_historical_mapping_targets", "true"); count != 0 {
		t.Errorf("mapping targets after audit failure = %d, want 0", count)
	}
	assertPolicyState(t, ctx, db, access.PolicyStatePreview, preview.Revision)
}

func TestApplyHistoricalMappingReplayAfterTargetChangeAndRevisionConflict(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, db, "mapping-race-admin@example.com", "ADMIN")
	histAlert := insertAlert(t, db, alertSeed{DetectionID: "det-race", DetectionVersion: "1.0.0", Legacy: true})
	rules := []access.HistoricalMappingRule{
		{DetectionID: "det-race", DetectionVersion: "1.0.0", AccessTags: []string{"identity"}},
	}
	preview, err := access.LoadHistoricalMappingPreview(ctx, db, rules)
	if err != nil {
		t.Fatalf("LoadHistoricalMappingPreview: %v", err)
	}
	if err := db.Exec(
		"UPDATE alerts SET access_tags = '[\"identity\"]'::jsonb WHERE id = ?", histAlert,
	).Error; err != nil {
		t.Fatalf("change target between preview and apply: %v", err)
	}
	request := access.HistoricalMappingApplyRequest{
		ExpectedRevision:      preview.Revision,
		PreviewFingerprint:    preview.Fingerprint,
		Rules:                 rules,
		ConfirmClassification: true,
	}
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, request); !errors.Is(err, access.ErrPreviewStale) {
		t.Errorf("apply after target changed = %v, want ErrPreviewStale", err)
	}
	if _, err := access.ReplaceGrants(ctx, db, adminID, preview.Revision, []access.Grant{
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionCaseRead},
	}); err != nil {
		t.Fatalf("ReplaceGrants: %v", err)
	}
	if _, err := access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID}, request); !errors.Is(err, access.ErrRevisionConflict) {
		t.Errorf("apply after revision change = %v, want ErrRevisionConflict", err)
	}
	if snapshot := loadAlertSnapshot(t, db, histAlert); snapshot.Classification != "UNCLASSIFIED" {
		t.Errorf("stale apply changed alert = %+v", snapshot)
	}
}

func TestApplyHistoricalMappingConcurrentDuplicateAndActivationRaces(t *testing.T) {
	t.Run("duplicate request applies once", func(t *testing.T) {
		db := databasetest.New(t)
		ctx := context.Background()
		adminID := insertUser(t, db, "mapping-concurrent-admin@example.com", "ADMIN")
		insertAlert(t, db, alertSeed{DetectionID: "det-concurrent", DetectionVersion: "1.0.0", Legacy: true})
		rules := []access.HistoricalMappingRule{
			{DetectionID: "det-concurrent", DetectionVersion: "1.0.0", AccessTags: []string{"identity", "hr"}},
		}
		preview, err := access.LoadHistoricalMappingPreview(ctx, db, rules)
		if err != nil {
			t.Fatalf("LoadHistoricalMappingPreview: %v", err)
		}
		request := access.HistoricalMappingApplyRequest{
			ExpectedRevision:      preview.Revision,
			PreviewFingerprint:    preview.Fingerprint,
			Rules:                 rules,
			ConfirmClassification: true,
		}
		start := make(chan struct{})
		var wait sync.WaitGroup
		results := make([]access.HistoricalMappingApplication, 2)
		errs := make([]error, 2)
		for index := range results {
			wait.Add(1)
			go func(index int) {
				defer wait.Done()
				<-start
				results[index], errs[index] = access.ApplyHistoricalMapping(ctx, db,
					access.PolicyActor{UserID: adminID}, request)
			}(index)
		}
		close(start)
		wait.Wait()
		replayed := 0
		fresh := 0
		for index, err := range errs {
			if err != nil {
				t.Errorf("concurrent apply %d error = %v", index, err)
				continue
			}
			if results[index].ClassifiedAlerts != 1 {
				t.Errorf("concurrent apply %d classified = %d, want 1", index, results[index].ClassifiedAlerts)
			}
			if results[index].Replayed {
				replayed++
			} else {
				fresh++
			}
		}
		if fresh != 1 || replayed != 1 {
			t.Errorf("concurrent duplicates = %d fresh, %d replayed; want 1 and 1", fresh, replayed)
		}
		if count := countRows(t, db, "access_historical_mapping_applications", "true"); count != 1 {
			t.Errorf("mapping applications after race = %d, want 1", count)
		}
		events, _, err := audit.List(ctx, db, audit.Filter{EventName: historicalMappingAuditEvent}, 1, 20)
		if err != nil {
			t.Fatalf("list mapping audit after race: %v", err)
		}
		if len(events) != 1 {
			t.Errorf("mapping audit after race = %d, want 1", len(events))
		}
	})

	t.Run("mapping and activation serialize", func(t *testing.T) {
		db := databasetest.New(t)
		ctx := context.Background()
		adminID := insertUser(t, db, "mapping-activation-race@example.com", "ADMIN")
		insertAlert(t, db, alertSeed{DetectionID: "det-activate-race", DetectionVersion: "1.0.0", Legacy: true})
		rules := []access.HistoricalMappingRule{
			{DetectionID: "det-activate-race", DetectionVersion: "1.0.0", AccessTags: []string{"identity"}},
		}
		mappingPreview, err := access.LoadHistoricalMappingPreview(ctx, db, rules)
		if err != nil {
			t.Fatalf("LoadHistoricalMappingPreview: %v", err)
		}
		activationPreview, err := access.LoadPreview(ctx, db)
		if err != nil {
			t.Fatalf("LoadPreview: %v", err)
		}
		start := make(chan struct{})
		var wait sync.WaitGroup
		var mappingErr, activationErr error
		wait.Add(2)
		go func() {
			defer wait.Done()
			<-start
			_, mappingErr = access.ApplyHistoricalMapping(ctx, db, access.PolicyActor{UserID: adminID},
				access.HistoricalMappingApplyRequest{
					ExpectedRevision:      mappingPreview.Revision,
					PreviewFingerprint:    mappingPreview.Fingerprint,
					Rules:                 rules,
					ConfirmClassification: true,
				})
		}()
		go func() {
			defer wait.Done()
			<-start
			_, activationErr = access.ActivatePolicy(ctx, db, adminID, access.ActivationRequest{
				ExpectedRevision:       activationPreview.State.Revision,
				PreviewFingerprint:     activationPreview.Fingerprint,
				ConfirmAccessLoss:      true,
				ConfirmWritersUpgraded: true,
			})
		}()
		close(start)
		wait.Wait()
		state, err := access.CurrentPolicy(ctx, db)
		if err != nil {
			t.Fatalf("CurrentPolicy after race: %v", err)
		}
		switch state.State {
		case access.PolicyStateActive:
			if activationErr != nil {
				t.Errorf("active policy but activation error = %v", activationErr)
			}
			if !errors.Is(mappingErr, access.ErrClassificationPreview) {
				t.Errorf("activation won race but mapping error = %v, want ErrClassificationPreview", mappingErr)
			}
		case access.PolicyStatePreview:
			if mappingErr != nil {
				t.Errorf("preview policy but mapping error = %v", mappingErr)
			}
			if !errors.Is(activationErr, access.ErrPreviewStale) {
				t.Errorf("mapping won race but activation error = %v, want ErrPreviewStale", activationErr)
			}
		default:
			t.Errorf("policy state after race = %q", state.State)
		}
	})
}

func TestAlertSnapshotGuardRejectsLedgerClassificationAfterActivation(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, db, "mapping-active-guard-admin@example.com", "ADMIN")
	alertID := insertAlert(t, db, alertSeed{
		DetectionID: "det-active-guard", DetectionVersion: "1.0.0", Legacy: true,
	})
	var applicationID string
	if err := db.Raw(`
		INSERT INTO access_historical_mapping_applications
			(request_fingerprint, rules, preview_revision, classified_alerts)
		VALUES (?, '[]'::jsonb, 1, 1)
		RETURNING id::text AS id`, strings.Repeat("d", 64)).Scan(&applicationID).Error; err != nil {
		t.Fatalf("insert active guard application: %v", err)
	}
	if err := db.Exec(`
		INSERT INTO access_historical_mapping_targets
			(application_id, alert_id, previous_classification, previous_tags,
			 new_classification, new_tags)
		VALUES (?, ?, 'UNCLASSIFIED', '[]'::jsonb, 'CLASSIFIED', '["identity"]'::jsonb)`,
		applicationID, alertID).Error; err != nil {
		t.Fatalf("insert active guard target: %v", err)
	}
	activation, err := access.LoadPreview(ctx, db)
	if err != nil {
		t.Fatalf("LoadPreview: %v", err)
	}
	if _, err := access.ActivatePolicy(ctx, db, adminID, access.ActivationRequest{
		ExpectedRevision:       activation.State.Revision,
		PreviewFingerprint:     activation.Fingerprint,
		ConfirmAccessLoss:      true,
		ConfirmWritersUpgraded: true,
	}); err != nil {
		t.Fatalf("ActivatePolicy: %v", err)
	}
	err = db.Exec(`
		UPDATE alerts
		SET access_classification = 'CLASSIFIED', access_tags = '["identity"]'::jsonb
		WHERE id = ?`, alertID).Error
	if err == nil {
		t.Fatal("direct ledger classification succeeded after activation")
	}
	if !strings.Contains(err.Error(), "unresolved alert access classification cannot change") {
		t.Errorf("active classification error = %v, want snapshot guard", err)
	}
}

func TestAlertSnapshotGuardRejectsForgedMalformedClassification(t *testing.T) {
	db := databasetest.New(t)
	malformedAlert := insertAlert(t, db, alertSeed{
		DetectionID: "Bad ID", DetectionVersion: "1.0", Legacy: true,
	})
	var applicationID string
	if err := db.Raw(`
		INSERT INTO access_historical_mapping_applications
			(request_fingerprint, rules, preview_revision, classified_alerts)
		VALUES (?, '[]'::jsonb, 1, 1)
		RETURNING id::text AS id`, strings.Repeat("c", 64)).Scan(&applicationID).Error; err != nil {
		t.Fatalf("insert malformed guard application: %v", err)
	}
	if err := db.Exec(`
		INSERT INTO access_historical_mapping_targets
			(application_id, alert_id, previous_classification, previous_tags,
			 new_classification, new_tags)
		VALUES (?, ?, 'UNCLASSIFIED', '[]'::jsonb, 'CLASSIFIED', '["identity"]'::jsonb)`,
		applicationID, malformedAlert).Error; err != nil {
		t.Fatalf("insert malformed guard target: %v", err)
	}
	if err := db.Exec(`
		UPDATE alerts
		SET access_classification = 'CLASSIFIED', access_tags = '["identity"]'::jsonb
		WHERE id = ?`, malformedAlert).Error; err == nil {
		t.Fatal("malformed alert classified with forged matching ledger row")
	} else if !strings.Contains(err.Error(), "unresolved alert access classification cannot change") {
		t.Errorf("malformed classification error = %v, want snapshot guard", err)
	}
}

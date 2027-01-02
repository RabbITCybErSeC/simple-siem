package cases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"gorm.io/gorm"
)

func activateAccessForTest(t *testing.T, database *gorm.DB) {
	t.Helper()
	if err := database.Exec(
		"UPDATE access_policy SET state = 'ACTIVE', revision = revision + 1, updated_at = now() WHERE id",
	).Error; err != nil {
		t.Fatalf("activate access policy: %v", err)
	}
}

func grantAccessForTest(t *testing.T, database *gorm.DB, role, tag string, actions ...string) {
	t.Helper()
	for _, action := range actions {
		if err := database.Exec(
			"INSERT INTO access_grants (role_name, access_tag, permission) VALUES (?, ?, ?)",
			role, tag, action,
		).Error; err != nil {
			t.Fatalf("grant %s %s to %s: %v", action, tag, role, err)
		}
	}
}

func insertClassifiedAlertForTest(
	t *testing.T, database *gorm.DB, summary string, tags []string, status string,
) string {
	t.Helper()
	if status == "" {
		status = "OPEN"
	}
	normalized, err := access.NormalizeTags(tags)
	if err != nil {
		t.Fatalf("normalize tags %v: %v", tags, err)
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		t.Fatalf("encode tags: %v", err)
	}
	var alertID string
	err = database.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, first_event_at,
		                    last_event_at, evidence_count, occurrence_count,
		                    access_classification, access_tags)
		VALUES ('brute-force', '1.0.0', gen_random_uuid()::text, 1, '{}'::jsonb, '{}'::jsonb,
		        ?, 'HIGH', ?, now() - interval '20 minutes', now() - interval '10 minutes',
		        1, 1, 'CLASSIFIED', ?::jsonb)
		RETURNING id::text AS id`,
		summary, status, string(encoded),
	).Scan(&alertID).Error
	if err != nil {
		t.Fatalf("insert classified alert %q: %v", summary, err)
	}
	return alertID
}

func TestActivePolicyRecurrenceAndOnCallRequireVisibility(t *testing.T) {
	t.Run("recurrence skips an inherited assignee without the new tag", func(t *testing.T) {
		service, database := newTestService(t, 50)
		activateAccessForTest(t, database)
		grantAccessForTest(t, database, "ANALYST", "hr",
			"alert:read", "case:read", "case:write", "case:close", "case:merge")
		grantAccessForTest(t, database, "ADMIN", "identity",
			"alert:read", "case:read", "case:write", "case:close", "case:merge")
		analyst := createUser(t, database, "analyst@example.com", "ANALYST")
		adminCandidate := createUser(t, database, "admin-candidate@example.com", "ADMIN")
		if err := database.Exec("UPDATE users SET on_call = false WHERE id = ?", analyst).Error; err != nil {
			t.Fatalf("take analyst off call: %v", err)
		}

		previousCase := insertCase(t, database, caseFixture{
			Title: "Previous HR case", Status: StatusClosed, AssigneeID: &analyst,
		})
		previousAlert := insertClassifiedAlertForTest(t, database, "Previous HR alert",
			[]string{"hr"}, "CLOSED")
		linkCaseAlert(t, database, previousCase.ID, previousAlert)

		newAlert := insertClassifiedAlertForTest(t, database, "New identity alert",
			[]string{"identity"}, "OPEN")
		runAlertCreated(t, service, database, alerts.NewAlert{
			ID:              newAlert,
			DetectionID:     "brute-force",
			Title:           "New identity alert",
			Severity:        alerts.SeverityHigh,
			FirstEventAt:    testFirstEventAt,
			LastEventAt:     testLastEventAt,
			PreviousAlertID: &previousAlert,
		})

		stored := loadCaseForAlert(t, database, newAlert)
		if stored.AssigneeUserID == nil || *stored.AssigneeUserID != adminCandidate {
			t.Errorf("recurrence assignee = %v, want visible on-call admin %q",
				stored.AssigneeUserID, adminCandidate)
		}
	})

	t.Run("recurrence inherits an assignee who still has visibility", func(t *testing.T) {
		service, database := newTestService(t, 50)
		activateAccessForTest(t, database)
		grantAccessForTest(t, database, "ANALYST", "hr",
			"alert:read", "case:read", "case:write", "case:close", "case:merge")
		analyst := createUser(t, database, "analyst@example.com", "ANALYST")
		createUser(t, database, "on-call-other@example.com", "ADMIN")
		if err := database.Exec("UPDATE users SET on_call = false WHERE id = ?", analyst).Error; err != nil {
			t.Fatalf("take analyst off call: %v", err)
		}
		previousCase := insertCase(t, database, caseFixture{
			Title: "Previous HR case", Status: StatusClosed, AssigneeID: &analyst,
		})
		previousAlert := insertClassifiedAlertForTest(t, database, "Previous HR alert",
			[]string{"hr"}, "CLOSED")
		linkCaseAlert(t, database, previousCase.ID, previousAlert)
		rotationBefore := loadRotation(t, database)

		newAlert := insertClassifiedAlertForTest(t, database, "New HR alert",
			[]string{"hr"}, "OPEN")
		runAlertCreated(t, service, database, alerts.NewAlert{
			ID:              newAlert,
			DetectionID:     "brute-force",
			Title:           "New HR alert",
			Severity:        alerts.SeverityHigh,
			FirstEventAt:    testFirstEventAt,
			LastEventAt:     testLastEventAt,
			PreviousAlertID: &previousAlert,
		})

		stored := loadCaseForAlert(t, database, newAlert)
		if stored.AssigneeUserID == nil || *stored.AssigneeUserID != analyst {
			t.Errorf("recurrence assignee = %v, want inherited analyst %q",
				stored.AssigneeUserID, analyst)
		}
		rotationAfter := loadRotation(t, database)
		if (rotationBefore == nil) != (rotationAfter == nil) ||
			(rotationBefore != nil && *rotationBefore != *rotationAfter) {
			t.Errorf("rotation changed from %v to %v for inherited assignee", rotationBefore, rotationAfter)
		}
	})

	t.Run("automatic on-call assignment skips invisible users", func(t *testing.T) {
		service, database := newTestService(t, 50)
		activateAccessForTest(t, database)
		grantAccessForTest(t, database, "ANALYST", "hr",
			"alert:read", "case:read", "case:write", "case:close", "case:merge")
		analyst := createUser(t, database, "analyst@example.com", "ANALYST")
		adminCandidate := createUser(t, database, "admin-candidate@example.com", "ADMIN")
		grantAccessForTest(t, database, "ADMIN", "identity",
			"alert:read", "case:read", "case:write", "case:close", "case:merge")

		identityAlert := insertClassifiedAlertForTest(t, database, "Identity alert",
			[]string{"identity"}, "OPEN")
		runAlertCreated(t, service, database, alerts.NewAlert{
			ID: identityAlert, DetectionID: "brute-force", Title: "Identity alert",
			Severity: alerts.SeverityHigh, FirstEventAt: testFirstEventAt, LastEventAt: testLastEventAt,
		})
		identityCase := loadCaseForAlert(t, database, identityAlert)
		if identityCase.AssigneeUserID == nil || *identityCase.AssigneeUserID != adminCandidate {
			t.Errorf("identity case assignee = %v, want admin %q", identityCase.AssigneeUserID, adminCandidate)
		}

		if err := database.Exec("UPDATE users SET on_call = false WHERE id = ?", adminCandidate).Error; err != nil {
			t.Fatalf("take admin off call: %v", err)
		}
		hrAlert := insertClassifiedAlertForTest(t, database, "HR alert", []string{"hr"}, "OPEN")
		runAlertCreated(t, service, database, alerts.NewAlert{
			ID: hrAlert, DetectionID: "brute-force", Title: "HR alert",
			Severity: alerts.SeverityHigh, FirstEventAt: testFirstEventAt, LastEventAt: testLastEventAt,
		})
		hrCase := loadCaseForAlert(t, database, hrAlert)
		if hrCase.AssigneeUserID == nil || *hrCase.AssigneeUserID != analyst {
			t.Errorf("HR case assignee = %v, want analyst %q", hrCase.AssigneeUserID, analyst)
		}

		if err := database.Exec("UPDATE users SET on_call = false WHERE id = ?", analyst).Error; err != nil {
			t.Fatalf("take analyst off call: %v", err)
		}
		unassignedAlert := insertClassifiedAlertForTest(t, database, "Unassigned HR alert",
			[]string{"hr"}, "OPEN")
		runAlertCreated(t, service, database, alerts.NewAlert{
			ID: unassignedAlert, DetectionID: "brute-force", Title: "Unassigned HR alert",
			Severity: alerts.SeverityHigh, FirstEventAt: testFirstEventAt, LastEventAt: testLastEventAt,
		})
		unassigned := loadCaseForAlert(t, database, unassignedAlert)
		if unassigned.AssigneeUserID != nil {
			t.Errorf("case assignee = %v, want unassigned when no on-call user is visible",
				unassigned.AssigneeUserID)
		}
	})
}

func TestActivePolicyBulkCloseRechecksScopedGrants(t *testing.T) {
	service, database := newTestService(t, 50)
	activateAccessForTest(t, database)
	grantAccessForTest(t, database, "ANALYST", "hr",
		"alert:read", "case:read", "case:write", "case:close", "case:merge")
	analyst := createUser(t, database, "analyst@example.com", "ANALYST")

	first := insertCase(t, database, caseFixture{Title: "First HR case"})
	firstAlert := insertClassifiedAlertForTest(t, database, "First HR alert", []string{"hr"}, "OPEN")
	linkCaseAlert(t, database, first.ID, firstAlert)
	second := insertCase(t, database, caseFixture{Title: "Second HR case"})
	secondAlert := insertClassifiedAlertForTest(t, database, "Second HR alert", []string{"hr"}, "OPEN")
	linkCaseAlert(t, database, second.ID, secondAlert)

	if err := database.Exec(`
		CREATE FUNCTION revoke_hr_grants() RETURNS trigger AS $$
		BEGIN
			DELETE FROM access_grants WHERE role_name = 'ANALYST' AND access_tag = 'hr';
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create scoped revoke function: %v", err)
	}
	if err := database.Exec(fmt.Sprintf(`
		CREATE TRIGGER revoke_hr_grants AFTER UPDATE ON cases
		FOR EACH ROW WHEN (NEW.id = '%s' AND NEW.status = 'CLOSED')
		EXECUTE FUNCTION revoke_hr_grants()`, first.ID)).Error; err != nil {
		t.Fatalf("create scoped revoke trigger: %v", err)
	}

	results, err := service.BulkClose(context.Background(), testActor(analyst), BulkCloseRequest{
		Cases: []BulkCloseCase{
			{ID: first.ID, Version: first.Version},
			{ID: second.ID, Version: second.Version},
		},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonOther,
		Conclusion:    "Bulk close.",
	})
	if err != nil {
		t.Fatalf("BulkClose: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v, want 2", results)
	}
	if results[0].Status != BulkStatusClosed {
		t.Errorf("first result = %+v, want CLOSED", results[0])
	}
	if results[0].Case != nil {
		t.Errorf("first result summary = %+v, want no summary after the trigger revoked access", results[0].Case)
	}
	if results[1].Status != BulkStatusNotFound || results[1].Case != nil {
		t.Errorf("second result = %+v, want NOT_FOUND without summary after revocation", results[1])
	}
	if closed := loadCaseByID(t, database, first.ID); closed.Status != StatusClosed {
		t.Errorf("first case status = %q, want CLOSED", closed.Status)
	}
	after := loadCaseByID(t, database, second.ID)
	if after.Status != StatusOpen || after.Version != second.Version {
		t.Errorf("second case = %q version %d, want OPEN version %d",
			after.Status, after.Version, second.Version)
	}
}

func TestActivePolicyCloseLocksAlertsBeforeCase(t *testing.T) {
	service, database := newTestService(t, 50)
	activateAccessForTest(t, database)
	grantAccessForTest(t, database, "ANALYST", "hr",
		"alert:read", "case:read", "case:write", "case:close", "case:merge")
	analyst := createUser(t, database, "analyst@example.com", "ANALYST")

	stored := insertCase(t, database, caseFixture{Title: "Locked HR case"})
	firstAlert := insertClassifiedAlertForTest(t, database, "First HR alert", []string{"hr"}, "OPEN")
	linkCaseAlert(t, database, stored.ID, firstAlert)

	hold := database.Begin()
	if hold.Error != nil {
		t.Fatalf("begin alert lock: %v", hold.Error)
	}
	defer hold.Rollback()
	if err := hold.Exec(
		"SELECT id FROM alerts WHERE id = ? FOR UPDATE", firstAlert,
	).Error; err != nil {
		t.Fatalf("lock first linked alert: %v", err)
	}

	closed := make(chan error, 1)
	go func() {
		_, err := service.Close(context.Background(), testActor(analyst), stored.ID,
			newCloseRequest(stored.Version))
		closed <- err
	}()
	waitForBlockedLock(t, database)

	secondAlert := insertClassifiedAlertForTest(t, database, "Second HR alert", []string{"hr"}, "OPEN")
	linkCaseAlert(t, database, stored.ID, secondAlert)

	otherLocked := make(chan struct{})
	allowCaseUpdate := make(chan struct{})
	otherErrors := make(chan error, 1)
	go func() {
		otherErrors <- database.Transaction(func(tx *gorm.DB) error {
			var locked string
			if err := tx.Raw(
				"SELECT id::text AS id FROM alerts WHERE id = ? FOR UPDATE", secondAlert,
			).Scan(&locked).Error; err != nil {
				return err
			}
			close(otherLocked)
			<-allowCaseUpdate
			return service.EvidenceAdded(context.Background(), tx, secondAlert, testLastEventAt, 1)
		})
	}()
	select {
	case <-otherLocked:
	case err := <-otherErrors:
		t.Fatalf("lock second alert: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the second alert was not locked")
	}

	if err := hold.Commit().Error; err != nil {
		t.Fatalf("release first linked alert: %v", err)
	}

	// The safe lock order finishes Close without waiting on the newly linked
	// alert. The unsafe order holds the case row and waits on that alert, so
	// releasing the alert writer would deadlock the two transactions.
	var closeErr error
	closeFinished := false
	deadline := time.Now().Add(10 * time.Second)
	for !closeFinished {
		select {
		case closeErr = <-closed:
			closeFinished = true
			continue
		default:
		}
		var blocked int64
		if err := database.Raw(`
			SELECT count(*) FROM pg_locks
			JOIN pg_stat_activity ON pg_stat_activity.pid = pg_locks.pid
			WHERE NOT pg_locks.granted
			  AND pg_stat_activity.datname = current_database()`).Scan(&blocked).Error; err != nil {
			t.Fatalf("count blocked locks: %v", err)
		}
		if blocked > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Close did not finish or block on the new alert")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(allowCaseUpdate)
	if !closeFinished {
		closeErr = <-closed
	}
	if closeErr != nil {
		t.Fatalf("Close beside concurrent alert link: %v", closeErr)
	}
	if err := <-otherErrors; err != nil {
		t.Fatalf("concurrent alert update: %v", err)
	}
}

func TestActivePolicyAssignRejectsHiddenCasesAndTargets(t *testing.T) {
	service, database := newTestService(t, 50)
	activateAccessForTest(t, database)
	grantAccessForTest(t, database, "ANALYST", "hr",
		"alert:read", "case:read", "case:write", "case:close", "case:merge")
	grantAccessForTest(t, database, "READ_ONLY", "identity", "alert:read", "case:read")
	hrUser := createUser(t, database, "hr@example.com", "ANALYST")
	identityUser := createUser(t, database, "identity@example.com", "READ_ONLY")
	caseRow := insertCase(t, database, caseFixture{Title: "Mixed case"})
	identityAlert := insertClassifiedAlertForTest(t, database, "Identity alert",
		[]string{"identity"}, "OPEN")
	hrAlert := insertClassifiedAlertForTest(t, database, "HR alert", []string{"hr"}, "OPEN")
	linkCaseAlert(t, database, caseRow.ID, identityAlert)
	linkCaseAlert(t, database, caseRow.ID, hrAlert)

	if _, err := service.Assign(context.Background(), testActor(hrUser), caseRow.ID, &hrUser, caseRow.Version); !errors.Is(err, ErrCaseNotFound) {
		t.Errorf("hidden assign error = %v, want ErrCaseNotFound", err)
	}
	if after := loadCaseByID(t, database, caseRow.ID); after.AssigneeUserID != nil || after.Version != caseRow.Version {
		t.Errorf("hidden assign changed case: %+v", after)
	}

	hrOnly := insertCase(t, database, caseFixture{Title: "HR only"})
	hrAlertOnly := insertClassifiedAlertForTest(t, database, "HR only alert", []string{"hr"}, "OPEN")
	linkCaseAlert(t, database, hrOnly.ID, hrAlertOnly)
	updated, err := service.Assign(context.Background(), testActor(hrUser), hrOnly.ID, &hrUser, hrOnly.Version)
	if err != nil {
		t.Fatalf("visible assign: %v", err)
	}
	if updated.Assignee == nil || updated.Assignee.ID != hrUser {
		t.Errorf("assignee = %+v, want %s", updated.Assignee, hrUser)
	}
	if _, err := service.Assign(context.Background(), testActor(hrUser), hrOnly.ID,
		&identityUser, updated.Version); !errors.Is(err, ErrInvalidAssignee) {
		t.Errorf("invisible target error = %v, want ErrInvalidAssignee", err)
	}
}

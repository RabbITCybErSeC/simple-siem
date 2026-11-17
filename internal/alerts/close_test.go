package alerts

import (
	"errors"
	"slices"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

const unknownAlertID = "019ac000-0000-7000-8000-00000000ffff"

func createOpenAlert(t *testing.T, db *gorm.DB, runID, identityHash string) string {
	t.Helper()
	proposal := newProposal(runID, testEventTime)
	proposal.IdentityHash = identityHash
	return applyProposal(t, db, &Service{}, mergePolicy(), proposal).AlertID
}

func closeAlertsInTransaction(t *testing.T, db *gorm.DB, alertIDs []string) []string {
	t.Helper()
	var changed []string
	err := db.Transaction(func(tx *gorm.DB) error {
		var closeErr error
		changed, closeErr = Close(tx, alertIDs)
		return closeErr
	})
	if err != nil {
		t.Fatalf("Close(%v): %v", alertIDs, err)
	}
	return changed
}

func TestCloseClosesOpenAlertsInIDOrder(t *testing.T) {
	db := databasetest.New(t)
	runID := insertRun(t, db, testDetectionID)
	first := createOpenAlert(t, db, runID, "close-identity-a")
	second := createOpenAlert(t, db, runID, "close-identity-b")
	alreadyClosed := createOpenAlert(t, db, runID, "close-identity-c")
	closeAlert(t, db, alreadyClosed)
	if err := db.Exec(
		"UPDATE alerts SET updated_at = ? WHERE id IN ?", testEventTime, []string{first, second},
	).Error; err != nil {
		t.Fatalf("age alerts: %v", err)
	}
	before := map[string]alertRow{
		first:         loadAlert(t, db, first),
		second:        loadAlert(t, db, second),
		alreadyClosed: loadAlert(t, db, alreadyClosed),
	}
	auditsBefore := countRows(t, db, &audit.Event{})

	changed := closeAlertsInTransaction(t, db, []string{alreadyClosed, second, unknownAlertID, first})

	want := []string{first, second}
	slices.Sort(want)
	if !slices.Equal(changed, want) {
		t.Errorf("Close returned %v, want %v", changed, want)
	}
	for _, alertID := range want {
		after := loadAlert(t, db, alertID)
		if after.Status != "CLOSED" {
			t.Errorf("alert %s status = %q, want CLOSED", alertID, after.Status)
		}
		if after.Version != before[alertID].Version+1 {
			t.Errorf("alert %s version = %d, want %d", alertID, after.Version, before[alertID].Version+1)
		}
		if after.UpdatedAt == nil || !after.UpdatedAt.After(testEventTime) {
			t.Errorf("alert %s updated at = %v, want after %v", alertID, after.UpdatedAt, testEventTime)
		}
	}
	unchanged := loadAlert(t, db, alreadyClosed)
	if unchanged.Status != "CLOSED" || unchanged.Version != before[alreadyClosed].Version {
		t.Errorf("closed alert = %q version %d, want CLOSED version %d",
			unchanged.Status, unchanged.Version, before[alreadyClosed].Version)
	}
	if audits := countRows(t, db, &audit.Event{}); audits != auditsBefore {
		t.Errorf("audit gained %d rows, want none", audits-auditsBefore)
	}
	if events := storedAuditEvents(t, db, "simple_siem.alert.closed"); len(events) != 0 {
		t.Errorf("stored %d alert.closed audit events, want none", len(events))
	}
}

func TestCloseEmptyListIsNoOp(t *testing.T) {
	db := databasetest.New(t)

	changed := closeAlertsInTransaction(t, db, nil)

	if len(changed) != 0 {
		t.Errorf("Close(nil) = %v, want no ids", changed)
	}
	if alerts := countRows(t, db, &alertRow{}); alerts != 0 {
		t.Errorf("database has %d alerts, want 0", alerts)
	}
}

func TestCloseRollsBackWithCaller(t *testing.T) {
	db := databasetest.New(t)
	alertID := createOpenAlert(t, db, insertRun(t, db, testDetectionID), "close-identity-rollback")
	before := loadAlert(t, db, alertID)
	rollback := errors.New("roll back the close")

	err := db.Transaction(func(tx *gorm.DB) error {
		if _, err := Close(tx, []string{alertID}); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("transaction error = %v, want %v", err, rollback)
	}
	after := loadAlert(t, db, alertID)
	if after.Status != "OPEN" || after.Version != before.Version {
		t.Errorf("alert = %q version %d, want OPEN version %d", after.Status, after.Version, before.Version)
	}
}

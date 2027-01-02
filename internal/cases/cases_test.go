package cases

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"github.com/RabbITCybErSeC/simple-siem/internal/outbox"
	"gorm.io/gorm"
)

const testPublicURL = "https://siem.example.com"

const testSessionID = "6f9619ff-8b86-d011-b42d-00cf4fc964ff"

var (
	testNow          = time.Date(2026, 11, 15, 10, 15, 0, 0, time.UTC)
	testFirstEventAt = testNow.Add(-10 * time.Minute)
	testLastEventAt  = testNow.Add(-5 * time.Minute)
)

type testCursorPayload struct {
	SortValue string `json:"s"`
	ID        string `json:"i"`
	Filter    string `json:"f"`
}

func TestAlertCreatedOpensCase(t *testing.T) {
	service, db := newTestService(t, 50)
	alertID := insertAlert(t, db, "brute-force", "Brute force", alerts.SeverityHigh)

	runAlertCreated(t, service, db, alerts.NewAlert{
		ID:           alertID,
		DetectionID:  "brute-force",
		Title:        "  Brute force  ",
		Severity:     alerts.SeverityHigh,
		FirstEventAt: testFirstEventAt,
		LastEventAt:  testLastEventAt,
	})

	stored := loadCaseForAlert(t, db, alertID)
	if stored.Title != "Brute force" {
		t.Errorf("case title = %q, want the trimmed %q", stored.Title, "Brute force")
	}
	if stored.Severity != string(alerts.SeverityHigh) {
		t.Errorf("case severity = %q, want %q", stored.Severity, alerts.SeverityHigh)
	}
	if stored.Status != StatusOpen {
		t.Errorf("case status = %q, want %q", stored.Status, StatusOpen)
	}
	if stored.DetectionID != "brute-force" {
		t.Errorf("case detection = %q, want %q", stored.DetectionID, "brute-force")
	}
	if !stored.FirstEventAt.Equal(testFirstEventAt) || !stored.LastEventAt.Equal(testLastEventAt) {
		t.Errorf("case events = %v to %v, want %v to %v",
			stored.FirstEventAt, stored.LastEventAt, testFirstEventAt, testLastEventAt)
	}
	if stored.AssigneeUserID != nil {
		t.Errorf("case assignee = %q, want none", *stored.AssigneeUserID)
	}

	var sequence int64
	if err := db.Raw("SELECT last_value FROM case_number_seq").Scan(&sequence).Error; err != nil {
		t.Fatalf("read case number sequence: %v", err)
	}
	if stored.CaseNumber != sequence {
		t.Errorf("case number = %d, want the sequence value %d", stored.CaseNumber, sequence)
	}

	if links := countRows(t, db, "case_alerts WHERE case_id = ? AND alert_id = ?", stored.ID, alertID); links != 1 {
		t.Errorf("case has %d links to its alert, want 1", links)
	}

	audits, total, err := audit.List(context.Background(), db,
		audit.Filter{TargetType: "CASE", TargetID: stored.ID}, 1, 100)
	if err != nil {
		t.Fatalf("read case audit events: %v", err)
	}
	if total != 2 || len(audits) != 2 {
		t.Fatalf("case has %d audit events, want 2", total)
	}
	created, ok := findAuditEvent(audits, eventCaseCreated)
	if !ok {
		t.Fatalf("no %s audit event", eventCaseCreated)
	}
	expectSystemCaseEvent(t, created, "create")
	added, ok := findAuditEvent(audits, eventCaseAlertAdded)
	if !ok {
		t.Fatalf("no %s audit event", eventCaseAlertAdded)
	}
	expectSystemCaseEvent(t, added, "add_alert")
	if want := map[string]any{"alertId": alertID}; !reflect.DeepEqual(added.Changes, want) {
		t.Errorf("alert_added changes = %v, want %v", added.Changes, want)
	}

	events := outboxEventsOfType(t, db, outbox.TypeCaseCreated)
	if len(events) != 1 {
		t.Fatalf("outbox has %d case.created rows, want 1", len(events))
	}
	event := events[0]
	if event.Version != 1 {
		t.Errorf("case.created version = %d, want 1", event.Version)
	}
	if event.SubjectType != "case" || event.SubjectID != stored.ID {
		t.Errorf("case.created subject = %s/%s, want case/%s", event.SubjectType, event.SubjectID, stored.ID)
	}
	var actor outbox.Actor
	if err := json.Unmarshal(event.Actor, &actor); err != nil {
		t.Fatalf("decode case.created actor: %v", err)
	}
	if actor != (outbox.Actor{Type: outbox.ActorSystem, ID: detectionEngineActorID}) {
		t.Errorf("case.created actor = %+v, want the detection engine", actor)
	}

	want := map[string]any{
		"caseId":         stored.ID,
		"caseNumber":     float64(stored.CaseNumber),
		"title":          "Brute force",
		"severity":       string(alerts.SeverityHigh),
		"detectionId":    "brute-force",
		"alertId":        alertID,
		"link":           testPublicURL + "/cases/" + strconv.FormatInt(stored.CaseNumber, 10),
		"previousCaseId": nil,
	}
	if payload := decodeObject(t, event.Payload); !reflect.DeepEqual(payload, want) {
		t.Errorf("case.created payload = %v, want %v", payload, want)
	}
}

func TestAlertCreatedRollsBackWithTransaction(t *testing.T) {
	service, db := newTestService(t, 50)
	alertID := insertAlert(t, db, "brute-force", "Brute force", alerts.SeverityHigh)
	rollback := errors.New("roll back the alert")

	err := db.Transaction(func(tx *gorm.DB) error {
		if _, err := service.AlertCreated(context.Background(), tx, newAlert(alertID, "brute-force", "Brute force")); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("transaction error = %v, want %v", err, rollback)
	}
	expectNoCaseWrites(t, db, "after the rollback")
}

func TestAlertCreatedNormalizesTitle(t *testing.T) {
	service, db := newTestService(t, 50)
	tests := []struct {
		name  string
		title string
		want  string
	}{
		{"empty", "", "Alert from detection-1"},
		{"blank", "   ", "Alert from detection-1"},
		{"over 500 runes", strings.Repeat("é", 501), strings.Repeat("é", 500)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, _, stored := openAlertCase(t, service, db, "detection-1", test.title)
			if stored.Title != test.want {
				t.Errorf("case title = %q (%d runes), want %q (%d runes)",
					stored.Title, len([]rune(stored.Title)), test.want, len([]rune(test.want)))
			}
		})
	}
}

func TestAlertCreatedRejectsInvalidSeverity(t *testing.T) {
	service, db := newTestService(t, 50)
	alertID := insertAlert(t, db, "detection-1", "summary", alerts.SeverityHigh)

	err := db.Transaction(func(tx *gorm.DB) error {
		alert := newAlert(alertID, "detection-1", "Brute force")
		alert.Severity = alerts.Severity("CRITICAL")
		_, err := service.AlertCreated(context.Background(), tx, alert)
		return err
	})
	if !errors.Is(err, ErrInvalidSeverity) {
		t.Fatalf("AlertCreated error = %v, want ErrInvalidSeverity", err)
	}
	expectNoCaseWrites(t, db, "after an invalid severity")
}

func TestAlertCreatedAssignsOnCallInRotation(t *testing.T) {
	service, db := newTestService(t, 50)
	firstUser := createUser(t, db, "first@example.com", "ANALYST")
	secondUser := createUser(t, db, "second@example.com", "ANALYST")
	rotation := []string{firstUser, secondUser}
	slices.Sort(rotation)
	want := []string{rotation[0], rotation[1], rotation[0]}

	opened := make([]caseRow, len(want))
	for index, assignee := range want {
		_, _, stored := openAlertCase(t, service, db, "brute-force", "Brute force")
		opened[index] = stored
		if stored.AssigneeUserID == nil {
			t.Fatalf("case %d has no assignee, want %q", index+1, assignee)
		}
		if *stored.AssigneeUserID != assignee {
			t.Errorf("case %d assignee = %q, want %q", index+1, *stored.AssigneeUserID, assignee)
		}
		if stored.Status != StatusOpen {
			t.Errorf("case %d status = %q, want %q", index+1, stored.Status, StatusOpen)
		}

		audits, total, err := audit.List(context.Background(), db,
			audit.Filter{TargetType: "CASE", TargetID: stored.ID}, 1, 100)
		if err != nil {
			t.Fatalf("read case %d audit events: %v", index+1, err)
		}
		if total != 3 {
			t.Fatalf("case %d has %d audit events, want 3", index+1, total)
		}
		assigned, ok := findAuditEvent(audits, eventCaseAssigned)
		if !ok {
			t.Fatalf("case %d has no %s audit event", index+1, eventCaseAssigned)
		}
		expectSystemCaseEvent(t, assigned, "assign")
		wantChanges := map[string]any{"assigneeId": assignee, "onCall": true}
		if !reflect.DeepEqual(assigned.Changes, wantChanges) {
			t.Errorf("case %d assigned changes = %v, want %v", index+1, assigned.Changes, wantChanges)
		}
	}

	if lastUserID := loadRotation(t, db); lastUserID == nil {
		t.Errorf("rotation last user is unset, want %q", want[len(want)-1])
	} else if *lastUserID != want[len(want)-1] {
		t.Errorf("rotation last user = %q, want %q", *lastUserID, want[len(want)-1])
	}

	events := outboxEventsOfType(t, db, outbox.TypeCaseAssigned)
	if len(events) != len(want) {
		t.Fatalf("outbox has %d case.assigned rows, want %d", len(events), len(want))
	}
	for index, event := range events {
		wantPayload := map[string]any{
			"caseId":     opened[index].ID,
			"caseNumber": float64(opened[index].CaseNumber),
			"assigneeId": want[index],
			"onCall":     true,
			"link":       testPublicURL + "/cases/" + strconv.FormatInt(opened[index].CaseNumber, 10),
		}
		if payload := decodeObject(t, event.Payload); !reflect.DeepEqual(payload, wantPayload) {
			t.Errorf("case.assigned %d payload = %v, want %v", index+1, payload, wantPayload)
		}
	}
}

func TestAlertCreatedLeavesCaseUnassignedWithoutOnCall(t *testing.T) {
	service, db := newTestService(t, 50)

	_, _, stored := openAlertCase(t, service, db, "brute-force", "Brute force")

	if stored.AssigneeUserID != nil {
		t.Errorf("case assignee = %q, want none", *stored.AssigneeUserID)
	}
	if events := outboxEventsOfType(t, db, outbox.TypeCaseAssigned); len(events) != 0 {
		t.Errorf("outbox has %d case.assigned rows, want 0", len(events))
	}
	if lastUserID := loadRotation(t, db); lastUserID != nil {
		t.Errorf("rotation last user = %q, want none", *lastUserID)
	}
}

func TestAlertCreatedSkipsOnCallUsersWhoCannotTakeTheCase(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, db *gorm.DB)
	}{
		{
			name: "user without case:write",
			prepare: func(t *testing.T, db *gorm.DB) {
				createUser(t, db, "reader@example.com", "READ_ONLY")
			},
		},
		{
			name: "disabled user",
			prepare: func(t *testing.T, db *gorm.DB) {
				userID := createUser(t, db, "disabled@example.com", "ANALYST")
				if err := db.Exec("UPDATE users SET status = 'DISABLED' WHERE id = ?", userID).Error; err != nil {
					t.Fatalf("disable user: %v", err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, db := newTestService(t, 50)
			test.prepare(t, db)

			if _, _, stored := openAlertCase(t, service, db, "brute-force", "Brute force"); stored.AssigneeUserID != nil {
				t.Errorf("case assignee = %q, want none", *stored.AssigneeUserID)
			}
		})
	}
}

func TestRecurrenceInheritsAssignee(t *testing.T) {
	service, db := newTestService(t, 50)
	alice := createUser(t, db, "alice@example.com", "ANALYST")
	createUser(t, db, "bob@example.com", "ANALYST")
	if err := db.Exec("UPDATE users SET on_call = false WHERE id = ?", alice).Error; err != nil {
		t.Fatalf("take Alice off call: %v", err)
	}
	closedCase, closedAlert := closedCaseWithAlert(t, db, caseFixture{
		Title: "Closed", AssigneeID: &alice,
	})
	rotationBefore := loadRotation(t, db)

	_, _, recurrence := runRecurrence(t, service, db, closedAlert, "brute-force", "Recurrence")

	if recurrence.Status != StatusOpen {
		t.Errorf("recurrence status = %q, want %q", recurrence.Status, StatusOpen)
	}
	if recurrence.AssigneeUserID == nil || *recurrence.AssigneeUserID != alice {
		t.Errorf("recurrence assignee = %v, want Alice %q", recurrence.AssigneeUserID, alice)
	}
	if recurrence.PreviousCaseID == nil || *recurrence.PreviousCaseID != closedCase.ID {
		t.Errorf("recurrence previous case = %v, want %q", recurrence.PreviousCaseID, closedCase.ID)
	}
	if !reflect.DeepEqual(loadRotation(t, db), rotationBefore) {
		t.Errorf("on-call rotation moved for an inherited assignee")
	}

	assignedOutbox := outboxEventsOfType(t, db, outbox.TypeCaseAssigned)
	if len(assignedOutbox) != 1 {
		t.Fatalf("outbox has %d case.assigned rows, want 1", len(assignedOutbox))
	}
	wantPayload := map[string]any{
		"caseId":         recurrence.ID,
		"caseNumber":     float64(recurrence.CaseNumber),
		"assigneeId":     alice,
		"onCall":         false,
		"recurrence":     true,
		"previousCaseId": closedCase.ID,
		"link":           testPublicURL + "/cases/" + strconv.FormatInt(recurrence.CaseNumber, 10),
	}
	if payload := decodeObject(t, assignedOutbox[0].Payload); !reflect.DeepEqual(payload, wantPayload) {
		t.Errorf("case.assigned payload = %v, want %v", payload, wantPayload)
	}

	createdOutbox := outboxEventsOfType(t, db, outbox.TypeCaseCreated)
	if len(createdOutbox) != 1 {
		t.Fatalf("outbox has %d case.created rows, want 1", len(createdOutbox))
	}
	if payload := decodeObject(t, createdOutbox[0].Payload); payload["previousCaseId"] != closedCase.ID {
		t.Errorf("case.created previousCaseId = %v, want %q", payload["previousCaseId"], closedCase.ID)
	}

	audits, _, err := audit.List(context.Background(), db,
		audit.Filter{TargetType: "CASE", TargetID: recurrence.ID}, 1, 100)
	if err != nil {
		t.Fatalf("read recurrence audit events: %v", err)
	}
	linked, ok := findAuditEvent(audits, eventCaseRecurrenceLinked)
	if !ok {
		t.Fatalf("no %s audit event", eventCaseRecurrenceLinked)
	}
	expectSystemCaseEvent(t, linked, "link_recurrence")
	if want := map[string]any{"previousCaseId": closedCase.ID}; !reflect.DeepEqual(linked.Changes, want) {
		t.Errorf("recurrence_linked changes = %v, want %v", linked.Changes, want)
	}
	assigned, ok := findAuditEvent(audits, eventCaseAssigned)
	if !ok {
		t.Fatalf("no inherited %s audit event", eventCaseAssigned)
	}
	if want := map[string]any{"assigneeId": alice, "recurrence": true}; !reflect.DeepEqual(assigned.Changes, want) {
		t.Errorf("assigned changes = %v, want %v", assigned.Changes, want)
	}
}

func TestRecurrenceFallsBackToOnCall(t *testing.T) {
	service, db := newTestService(t, 50)
	alice := createUser(t, db, "alice@example.com", "ANALYST")
	bob := createUser(t, db, "bob@example.com", "ANALYST")
	if err := db.Exec("UPDATE users SET status = 'DISABLED' WHERE id = ?", alice).Error; err != nil {
		t.Fatalf("disable Alice: %v", err)
	}
	closedCase, closedAlert := closedCaseWithAlert(t, db, caseFixture{
		Title: "Closed", AssigneeID: &alice,
	})

	_, _, recurrence := runRecurrence(t, service, db, closedAlert, "brute-force", "Recurrence")

	if recurrence.AssigneeUserID == nil || *recurrence.AssigneeUserID != bob {
		t.Errorf("recurrence assignee = %v, want Bob %q through on-call", recurrence.AssigneeUserID, bob)
	}
	if recurrence.PreviousCaseID == nil || *recurrence.PreviousCaseID != closedCase.ID {
		t.Errorf("recurrence previous case = %v, want %q", recurrence.PreviousCaseID, closedCase.ID)
	}
	if rotation := loadRotation(t, db); rotation == nil || *rotation != bob {
		t.Errorf("rotation last user = %v, want %q", rotation, bob)
	}
}

func TestRecurrenceUnassignedWithoutOnCall(t *testing.T) {
	service, db := newTestService(t, 50)
	closedCase, closedAlert := closedCaseWithAlert(t, db, caseFixture{Title: "Closed"})

	_, _, recurrence := runRecurrence(t, service, db, closedAlert, "brute-force", "Recurrence")

	if recurrence.AssigneeUserID != nil {
		t.Errorf("recurrence assignee = %q, want none", *recurrence.AssigneeUserID)
	}
	if recurrence.PreviousCaseID == nil || *recurrence.PreviousCaseID != closedCase.ID {
		t.Errorf("recurrence previous case = %v, want %q", recurrence.PreviousCaseID, closedCase.ID)
	}
	if events := outboxEventsOfType(t, db, outbox.TypeCaseAssigned); len(events) != 0 {
		t.Errorf("outbox has %d case.assigned rows, want 0", len(events))
	}
}

func TestSplitDoesNotLinkCase(t *testing.T) {
	service, db := newTestService(t, 50)
	bob := createUser(t, db, "bob@example.com", "ANALYST")
	openCase := insertCase(t, db, caseFixture{Title: "Open"})
	previousAlert := insertAlertRecord(t, db, alertFixture{
		DetectionID: "brute-force", Summary: "Split alert", Status: "OPEN",
	})
	linkCaseAlert(t, db, openCase.ID, previousAlert)

	_, _, split := runRecurrence(t, service, db, previousAlert, "brute-force", "Split")

	if split.PreviousCaseID != nil {
		t.Errorf("split previous case = %q, want none", *split.PreviousCaseID)
	}
	if split.AssigneeUserID == nil || *split.AssigneeUserID != bob {
		t.Errorf("split assignee = %v, want Bob %q through the rotation", split.AssigneeUserID, bob)
	}
	audits, _, err := audit.List(context.Background(), db,
		audit.Filter{TargetType: "CASE", TargetID: split.ID}, 1, 100)
	if err != nil {
		t.Fatalf("read split audit events: %v", err)
	}
	if _, ok := findAuditEvent(audits, eventCaseRecurrenceLinked); ok {
		t.Errorf("split wrote a %s audit event", eventCaseRecurrenceLinked)
	}
}

func TestRecurrenceCountsTowardGuardrail(t *testing.T) {
	service, db := newTestService(t, 1)
	openAlertCase(t, service, db, "noisy", "First")
	_, closedAlert := closedCaseWithAlert(t, db, caseFixture{Title: "Closed", DetectionID: "noisy"})

	outcome, _, recurrence := runRecurrence(t, service, db, closedAlert, "noisy", "Recurrence")

	if !outcome.GuardrailTripped {
		t.Errorf("recurrence did not trip the guardrail")
	}
	if recurrence.PreviousCaseID == nil || *recurrence.PreviousCaseID == "" {
		t.Errorf("recurrence previous case = %v, want the closed case", recurrence.PreviousCaseID)
	}
}

func TestRecurrenceFromAlertWithoutCase(t *testing.T) {
	service, db := newTestService(t, 50)
	bob := createUser(t, db, "bob@example.com", "ANALYST")
	previousAlert := insertAlertRecord(t, db, alertFixture{
		DetectionID: "brute-force", Summary: "Orphan alert", Status: "CLOSED",
	})

	_, _, recurrence := runRecurrence(t, service, db, previousAlert, "brute-force", "Orphan recurrence")

	if recurrence.PreviousCaseID != nil {
		t.Errorf("recurrence previous case = %q, want none", *recurrence.PreviousCaseID)
	}
	if recurrence.AssigneeUserID == nil || *recurrence.AssigneeUserID != bob {
		t.Errorf("recurrence assignee = %v, want Bob %q through the rotation", recurrence.AssigneeUserID, bob)
	}
}

func TestOnCallRotationIsSerialized(t *testing.T) {
	service, db := newTestService(t, 50)
	firstUser := createUser(t, db, "first@example.com", "ANALYST")
	secondUser := createUser(t, db, "second@example.com", "ANALYST")
	onCall := []string{firstUser, secondUser}

	detections := []string{"detection-a", "detection-b"}
	alertIDs := make([]string, len(detections))
	inputs := make([]alerts.NewAlert, len(detections))
	for index, detectionID := range detections {
		alertIDs[index] = insertAlert(t, db, detectionID, "Concurrent", alerts.SeverityHigh)
		inputs[index] = newAlert(alertIDs[index], detectionID, "Concurrent")
	}

	start := make(chan struct{})
	errs := make([]error, len(inputs))
	var wait sync.WaitGroup
	for index := range inputs {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			<-start
			errs[index] = db.Transaction(func(tx *gorm.DB) error {
				_, err := service.AlertCreated(context.Background(), tx, inputs[index])
				return err
			})
		}(index)
	}
	close(start)
	wait.Wait()

	for index, err := range errs {
		if err != nil {
			t.Fatalf("AlertCreated %d: %v", index+1, err)
		}
	}
	assignees := make([]string, len(alertIDs))
	for index, alertID := range alertIDs {
		stored := loadCaseForAlert(t, db, alertID)
		if stored.AssigneeUserID == nil {
			t.Fatalf("case %d has no assignee", index+1)
		}
		if !slices.Contains(onCall, *stored.AssigneeUserID) {
			t.Errorf("case %d assignee = %q, want one of the on-call users", index+1, *stored.AssigneeUserID)
		}
		assignees[index] = *stored.AssigneeUserID
	}
	if assignees[0] == assignees[1] {
		t.Errorf("both cases went to %q, want two different on-call users", assignees[0])
	}
}

func TestCaseCreationWithoutOnCallDoesNotLockRotation(t *testing.T) {
	service, db := newTestService(t, 50)
	firstAlertID := insertAlert(t, db, "detection-a", "First", alerts.SeverityHigh)
	secondAlertID := insertAlert(t, db, "detection-b", "Second", alerts.SeverityHigh)

	first := db.Begin()
	if first.Error != nil {
		t.Fatalf("begin first transaction: %v", first.Error)
	}
	defer first.Rollback()
	if _, err := service.AlertCreated(context.Background(), first, newAlert(firstAlertID, "detection-a", "First")); err != nil {
		t.Fatalf("first AlertCreated: %v", err)
	}

	// The first transaction stays open; the second must not wait on the
	// rotation row when nobody is on call.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	second := db.WithContext(ctx).Begin()
	if second.Error != nil {
		t.Fatalf("begin second transaction: %v", second.Error)
	}
	defer second.Rollback()
	if _, err := service.AlertCreated(ctx, second, newAlert(secondAlertID, "detection-b", "Second")); err != nil {
		t.Fatalf("second AlertCreated with nobody on call: %v", err)
	}
}

func TestGuardrailReportsEveryCasePastTheLimit(t *testing.T) {
	service, db := newTestService(t, 2)

	for index := 1; index <= 2; index++ {
		outcome, _, _ := openAlertCase(t, service, db, "noisy", "Noisy")
		if outcome.GuardrailTripped {
			t.Fatalf("case %d tripped the guardrail, want no report", index)
		}
	}

	outcome, _, _ := openAlertCase(t, service, db, "noisy", "Noisy")
	if !outcome.GuardrailTripped {
		t.Fatalf("case 3 did not trip the guardrail, want the crossing reported")
	}

	if outcome, _, _ := openAlertCase(t, service, db, "noisy", "Noisy"); !outcome.GuardrailTripped {
		t.Errorf("case 4 did not report the guardrail, want every case past the limit reported")
	}
	if outcome, _, _ := openAlertCase(t, service, db, "quiet", "Quiet"); outcome.GuardrailTripped {
		t.Errorf("another detection tripped the guardrail, want its own count")
	}

	if count := countRows(t, db, "event_outbox WHERE type = 'detection.status_changed'"); count != 0 {
		t.Errorf("outbox has %d detection.status_changed rows, want 0", count)
	}
	if count := countRows(t, db, "audit_events WHERE event_name LIKE '%detection.status_changed%'"); count != 0 {
		t.Errorf("audit has %d detection.status_changed rows, want 0", count)
	}

	service.now = func() time.Time { return testNow.Add(time.Hour) }
	if outcome, _, _ := openAlertCase(t, service, db, "noisy", "Noisy"); outcome.GuardrailTripped {
		t.Errorf("the next hour tripped the guardrail, want a fresh count")
	}
}

func TestGuardrailReportsAfterReenable(t *testing.T) {
	service, db := newTestService(t, 2)
	// The hour already tripped, as if the detection was re-enabled within it.
	if err := db.Exec(`
		INSERT INTO detection_guardrails (detection_id, hour_bucket, cases_opened)
		VALUES ('noisy', date_trunc('hour', ?::timestamptz), 3)`, testNow).Error; err != nil {
		t.Fatalf("seed guardrail row: %v", err)
	}

	outcome, _, _ := openAlertCase(t, service, db, "noisy", "Noisy")
	if !outcome.GuardrailTripped {
		t.Errorf("the next case after a re-enable did not report the guardrail, want it reported again")
	}
}

func TestEvidenceAddedMovesLastEventForward(t *testing.T) {
	service, db := newTestService(t, 50)
	_, alertID, before := openAlertCase(t, service, db, "brute-force", "Brute force")

	later := testLastEventAt.Add(30 * time.Minute)
	runEvidenceAdded(t, service, db, alertID, later, 3)

	after := loadCaseForAlert(t, db, alertID)
	if !after.LastEventAt.Equal(later) {
		t.Errorf("case last event = %v, want %v", after.LastEventAt, later)
	}
	if after.Version != before.Version {
		t.Errorf("case version = %d, want %d unchanged", after.Version, before.Version)
	}
	if !after.LastActivityAt.After(before.LastActivityAt) {
		t.Errorf("case last activity = %v, want later than %v", after.LastActivityAt, before.LastActivityAt)
	}

	events := outboxEventsOfType(t, db, outbox.TypeCaseEvidenceAdded)
	if len(events) != 1 {
		t.Fatalf("outbox has %d case.evidence_added rows, want 1", len(events))
	}
	want := map[string]any{
		"caseId":     after.ID,
		"caseNumber": float64(after.CaseNumber),
		"alertId":    alertID,
		"added":      float64(3),
		"link":       testPublicURL + "/cases/" + strconv.FormatInt(after.CaseNumber, 10),
	}
	if payload := decodeObject(t, events[0].Payload); !reflect.DeepEqual(payload, want) {
		t.Errorf("case.evidence_added payload = %v, want %v", payload, want)
	}
}

func TestEvidenceAddedKeepsLastEventWhenEvidenceIsOlder(t *testing.T) {
	service, db := newTestService(t, 50)
	_, alertID, before := openAlertCase(t, service, db, "brute-force", "Brute force")

	runEvidenceAdded(t, service, db, alertID, testFirstEventAt, 1)

	after := loadCaseForAlert(t, db, alertID)
	if !after.LastEventAt.Equal(before.LastEventAt) {
		t.Errorf("case last event moved back to %v, want it to stay at %v", after.LastEventAt, before.LastEventAt)
	}
	if after.Version != before.Version {
		t.Errorf("case version = %d, want %d unchanged", after.Version, before.Version)
	}
	if !after.LastActivityAt.After(before.LastActivityAt) {
		t.Errorf("case last activity = %v, want later than %v", after.LastActivityAt, before.LastActivityAt)
	}
}

func TestEvidenceAddedActivityMovesForwardInLongRun(t *testing.T) {
	service, db := newTestService(t, 50)
	_, alertID, opened := openAlertCase(t, service, db, "brute-force", "Brute force")
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")

	run := db.Begin()
	if run.Error != nil {
		t.Fatalf("begin the long run: %v", run.Error)
	}
	defer run.Rollback()
	var runClock time.Time
	if err := run.Raw("SELECT now()").Scan(&runClock).Error; err != nil {
		t.Fatalf("fix the run's clock: %v", err)
	}

	assigned, err := service.Assign(context.Background(), Actor{
		UserID: analyst, SessionID: testSessionID,
	}, opened.ID, &analyst, opened.Version)
	if err != nil {
		t.Fatalf("assign during the run: %v", err)
	}

	if err := service.EvidenceAdded(context.Background(), run, alertID, testLastEventAt.Add(time.Hour), 1); err != nil {
		t.Fatalf("EvidenceAdded in the long run: %v", err)
	}
	if err := run.Commit().Error; err != nil {
		t.Fatalf("commit the long run: %v", err)
	}

	after := loadCaseForAlert(t, db, alertID)
	if !after.LastActivityAt.After(assigned.LastActivityAt) {
		t.Errorf("case last activity = %v, want later than the assign's %v (run clock %v)",
			after.LastActivityAt, assigned.LastActivityAt, runClock)
	}
	if after.Version != assigned.Version {
		t.Errorf("case version = %d, want the assign's %d", after.Version, assigned.Version)
	}
}

func TestEvidenceAddedMovesFirstEventBack(t *testing.T) {
	service, db := newTestService(t, 50)
	writer := &alerts.Service{Hooks: service}
	policy := alerts.Policy{
		Mode: alerts.ModeMerge, CoalesceWindow: 30 * time.Minute, MaxAlertSpan: time.Hour,
	}
	runID := insertDetectionRun(t, db, "brute-force")
	ensureEnabledRuntime(t, db, "brute-force")

	firstEventAt := testNow.Add(-10 * time.Minute)
	tests := []struct {
		name       string
		identity   string
		evidenceAt time.Time
		wantFirst  time.Time
		wantLast   time.Time
	}{
		{"backfill", "identity-backfill", firstEventAt.Add(-20 * time.Minute), firstEventAt.Add(-20 * time.Minute), firstEventAt},
		{"later evidence", "identity-later", firstEventAt.Add(25 * time.Minute), firstEventAt, firstEventAt.Add(25 * time.Minute)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			created := applyAlertProposal(t, db, writer, policy,
				alertProposal(runID, "brute-force", test.identity, test.identity+"-1", firstEventAt))
			if created.Action != alerts.ActionCreated {
				t.Fatalf("first apply = %+v, want a created alert", created)
			}
			merged := applyAlertProposal(t, db, writer, policy,
				alertProposal(runID, "brute-force", test.identity, test.identity+"-2", test.evidenceAt))
			if merged.Action != alerts.ActionMerged || merged.AlertID != created.AlertID {
				t.Fatalf("second apply = %+v, want a merge into %q", merged, created.AlertID)
			}

			after := loadCaseForAlert(t, db, created.AlertID)
			if !after.FirstEventAt.Equal(test.wantFirst) {
				t.Errorf("case first event = %v, want %v", after.FirstEventAt, test.wantFirst)
			}
			if !after.LastEventAt.Equal(test.wantLast) {
				t.Errorf("case last event = %v, want %v", after.LastEventAt, test.wantLast)
			}
		})
	}
}

func TestEvidenceAddedChangesNothingForClosedCase(t *testing.T) {
	service, db := newTestService(t, 50)
	_, alertID, before := openAlertCase(t, service, db, "brute-force", "Brute force")
	if err := db.Exec(
		"UPDATE cases SET status = ?, outcome = ?, closure_reason = ?, closed_at = now() WHERE id = ?",
		StatusClosed, OutcomeAccepted, ClosureReasonOther, before.ID,
	).Error; err != nil {
		t.Fatalf("close case: %v", err)
	}
	eventsBefore := countRows(t, db, "event_outbox WHERE type = 'case.evidence_added'")

	runEvidenceAdded(t, service, db, alertID, testLastEventAt.Add(time.Hour), 2)

	after := loadCaseForAlert(t, db, alertID)
	if !after.LastEventAt.Equal(before.LastEventAt) || after.Version != before.Version {
		t.Errorf("closed case moved to %v version %d, want %v version %d",
			after.LastEventAt, after.Version, before.LastEventAt, before.Version)
	}
	if events := countRows(t, db, "event_outbox WHERE type = 'case.evidence_added'"); events != eventsBefore {
		t.Errorf("outbox gained %d case.evidence_added rows for a closed case, want none", events-eventsBefore)
	}
}

func TestEvidenceAddedIgnoresAlertWithoutCase(t *testing.T) {
	service, db := newTestService(t, 50)
	alertID := insertAlert(t, db, "brute-force", "Brute force", alerts.SeverityHigh)

	runEvidenceAdded(t, service, db, alertID, testLastEventAt, 1)

	if events := countRows(t, db, "event_outbox WHERE type = 'case.evidence_added'"); events != 0 {
		t.Errorf("outbox has %d case.evidence_added rows, want 0", events)
	}
}

func newTestService(t *testing.T, maxCasesPerHour int) (*Service, *gorm.DB) {
	t.Helper()
	db := databasetest.New(t)
	service := NewService(db, testPublicURL, maxCasesPerHour)
	service.now = func() time.Time { return testNow }
	return service, db
}

// openAlertCase inserts an alert and runs the hook in a transaction, as the
// alert writer does, and returns the alert id and the opened case.
func openAlertCase(t *testing.T, service *Service, db *gorm.DB, detectionID, title string) (alerts.CaseOutcome, string, caseRow) {
	t.Helper()
	alertID := insertAlert(t, db, detectionID, title, alerts.SeverityHigh)
	outcome := runAlertCreated(t, service, db, newAlert(alertID, detectionID, title))
	return outcome, alertID, loadCaseForAlert(t, db, alertID)
}

// newAlert builds the hook input for an alert inserted with insertAlert.
func newAlert(alertID, detectionID, title string) alerts.NewAlert {
	return alerts.NewAlert{
		ID:           alertID,
		DetectionID:  detectionID,
		Title:        title,
		Severity:     alerts.SeverityHigh,
		FirstEventAt: testFirstEventAt,
		LastEventAt:  testLastEventAt,
	}
}

func insertAlert(t *testing.T, db *gorm.DB, detectionID, summary string, severity alerts.Severity) string {
	t.Helper()
	return insertAlertRecord(t, db, alertFixture{
		DetectionID:  detectionID,
		Summary:      summary,
		Severity:     severity,
		FirstEventAt: testFirstEventAt,
		LastEventAt:  testLastEventAt,
	})
}

// runAlertCreated calls the hook inside a transaction, as the alert writer does.
func runAlertCreated(t *testing.T, service *Service, db *gorm.DB, alert alerts.NewAlert) alerts.CaseOutcome {
	t.Helper()
	var outcome alerts.CaseOutcome
	err := db.Transaction(func(tx *gorm.DB) error {
		var hookErr error
		outcome, hookErr = service.AlertCreated(context.Background(), tx, alert)
		return hookErr
	})
	if err != nil {
		t.Fatalf("AlertCreated(%q): %v", alert.Title, err)
	}
	return outcome
}

// closedCaseWithAlert seeds the closed case and alert a recurrence links to.
func closedCaseWithAlert(t *testing.T, db *gorm.DB, fixture caseFixture) (caseRow, string) {
	t.Helper()
	fixture.Status = StatusClosed
	if fixture.Title == "" {
		fixture.Title = "Closed case"
	}
	if fixture.DetectionID == "" {
		fixture.DetectionID = "det-closed"
	}
	closedCase := insertCase(t, db, fixture)
	closedAlert := insertAlertRecord(t, db, alertFixture{
		DetectionID: fixture.DetectionID, Summary: fixture.Title, Status: StatusClosed,
	})
	linkCaseAlert(t, db, closedCase.ID, closedAlert)
	return closedCase, closedAlert
}

// runRecurrence opens the alert that follows previousAlertID and returns its
// outcome and case.
func runRecurrence(t *testing.T, service *Service, db *gorm.DB, previousAlertID, detectionID, title string) (alerts.CaseOutcome, string, caseRow) {
	t.Helper()
	alertID := insertAlertRecord(t, db, alertFixture{
		DetectionID: detectionID, Summary: title, Status: "OPEN",
	})
	recurrence := newAlert(alertID, detectionID, title)
	recurrence.PreviousAlertID = &previousAlertID
	outcome := runAlertCreated(t, service, db, recurrence)
	return outcome, alertID, loadCaseForAlert(t, db, alertID)
}

func runEvidenceAdded(t *testing.T, service *Service, db *gorm.DB, alertID string, lastEventAt time.Time, added int) {
	t.Helper()
	err := db.Transaction(func(tx *gorm.DB) error {
		return service.EvidenceAdded(context.Background(), tx, alertID, lastEventAt, added)
	})
	if err != nil {
		t.Fatalf("EvidenceAdded(%q): %v", alertID, err)
	}
}

func loadCaseForAlert(t *testing.T, db *gorm.DB, alertID string) caseRow {
	t.Helper()
	var stored caseRow
	err := db.Raw(`
		SELECT cases.id::text AS id, cases.case_number, cases.title, cases.status,
		       cases.severity, cases.detection_id, cases.assignee_user_id::text AS assignee_user_id,
		       cases.first_event_at, cases.last_event_at, cases.last_activity_at,
		       cases.previous_case_id::text AS previous_case_id, cases.version
		FROM cases
		JOIN case_alerts ON case_alerts.case_id = cases.id
		WHERE case_alerts.alert_id = ?`, alertID).Scan(&stored).Error
	if err != nil {
		t.Fatalf("load case of alert %q: %v", alertID, err)
	}
	if stored.ID == "" {
		t.Fatalf("alert %q has no case", alertID)
	}
	return stored
}

func loadRotation(t *testing.T, db *gorm.DB) *string {
	t.Helper()
	var lastUserID *string
	if err := db.Raw(
		"SELECT last_user_id::text AS last_user_id FROM on_call_rotation WHERE id = 1",
	).Scan(&lastUserID).Error; err != nil {
		t.Fatalf("read on-call rotation: %v", err)
	}
	return lastUserID
}

func createUser(t *testing.T, db *gorm.DB, email, role string) string {
	t.Helper()
	var userID string
	err := db.Raw(`
		INSERT INTO users (email, display_name, on_call)
		VALUES (?, ?, true)
		RETURNING id::text AS id`, email, email).Scan(&userID).Error
	if err != nil {
		t.Fatalf("insert user %q: %v", email, err)
	}
	if err := db.Exec("INSERT INTO user_roles (user_id, role_name) VALUES (?, ?)", userID, role).Error; err != nil {
		t.Fatalf("assign role %q to %q: %v", role, email, err)
	}
	return userID
}

func findAuditEvent(events []audit.Event, name string) (audit.Event, bool) {
	for _, event := range events {
		if event.EventName == name {
			return event, true
		}
	}
	return audit.Event{}, false
}

// expectSystemCaseEvent checks the fields every alert-driven case event shares.
func expectSystemCaseEvent(t *testing.T, event audit.Event, action string) {
	t.Helper()
	if event.EventCategory != "CASE" {
		t.Errorf("%s category = %q, want CASE", event.EventName, event.EventCategory)
	}
	if event.EventOutcome != "SUCCESS" {
		t.Errorf("%s outcome = %q, want SUCCESS", event.EventName, event.EventOutcome)
	}
	if event.ActorType != "SYSTEM" {
		t.Errorf("%s actor type = %q, want SYSTEM", event.EventName, event.ActorType)
	}
	if event.ActorID != nil {
		t.Errorf("%s actor id = %q, want none", event.EventName, *event.ActorID)
	}
	if event.TargetType != "CASE" {
		t.Errorf("%s target type = %q, want CASE", event.EventName, event.TargetType)
	}
	if event.Action != action {
		t.Errorf("%s action = %q, want %q", event.EventName, event.Action, action)
	}
}

type storedOutboxEvent struct {
	Type        string `gorm:"column:type"`
	Version     int    `gorm:"column:version"`
	Actor       []byte `gorm:"column:actor"`
	SubjectType string `gorm:"column:subject_type"`
	SubjectID   string `gorm:"column:subject_id"`
	Payload     []byte `gorm:"column:payload"`
}

func outboxEventsOfType(t *testing.T, db *gorm.DB, eventType string) []storedOutboxEvent {
	t.Helper()
	var rows []storedOutboxEvent
	err := db.Raw(`
		SELECT type, version, actor, subject_type, subject_id, payload
		FROM event_outbox
		WHERE type = ?
		ORDER BY occurred_at, id`, eventType).Scan(&rows).Error
	if err != nil {
		t.Fatalf("read %s outbox rows: %v", eventType, err)
	}
	return rows
}

func decodeObject(t *testing.T, encoded []byte) map[string]any {
	t.Helper()
	if encoded == nil {
		return nil
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("decode %s: %v", encoded, err)
	}
	return decoded
}

// expectNoCaseWrites checks that the case service wrote nothing.
func expectNoCaseWrites(t *testing.T, db *gorm.DB, when string) {
	t.Helper()
	tables := []struct {
		name      string
		condition string
	}{
		{"cases", "cases"},
		{"case_alerts", "case_alerts"},
		{"audit_events", "audit_events WHERE target_type = 'CASE'"},
		{"event_outbox", "event_outbox"},
		{"detection_guardrails", "detection_guardrails"},
	}
	for _, table := range tables {
		if count := countRows(t, db, table.condition); count != 0 {
			t.Errorf("%s has %d rows %s, want 0", table.name, count, when)
		}
	}
}

func countRows(t *testing.T, db *gorm.DB, tableAndCondition string, arguments ...any) int64 {
	t.Helper()
	var count int64
	if err := db.Raw("SELECT count(*) FROM "+tableAndCondition, arguments...).Scan(&count).Error; err != nil {
		t.Fatalf("count %s: %v", tableAndCondition, err)
	}
	return count
}

// insertCase stores a case built from fixture and returns its identity.
type caseFixture struct {
	Title          string
	Status         string
	Severity       string
	DetectionID    string
	AssigneeID     *string
	Outcome        *string
	ClosureReason  *string
	Conclusion     *string
	FirstEventAt   time.Time
	LastEventAt    time.Time
	CreatedAt      time.Time
	ClosedAt       *time.Time
	ClosedBy       *string
	PreviousCaseID *string
}

func insertCase(t *testing.T, db *gorm.DB, fixture caseFixture) caseRow {
	t.Helper()
	if fixture.Title == "" {
		fixture.Title = "Case"
	}
	if fixture.Status == "" {
		fixture.Status = StatusOpen
	}
	if fixture.Severity == "" {
		fixture.Severity = string(alerts.SeverityHigh)
	}
	if fixture.DetectionID == "" {
		fixture.DetectionID = "brute-force"
	}
	if fixture.FirstEventAt.IsZero() {
		fixture.FirstEventAt = fixture.LastEventAt
	}
	if fixture.LastEventAt.IsZero() {
		fixture.LastEventAt = testLastEventAt
	}
	if fixture.CreatedAt.IsZero() {
		fixture.CreatedAt = testNow
	}
	if fixture.Status == StatusClosed {
		if fixture.Outcome == nil {
			fixture.Outcome = stringPointer(OutcomeAccepted)
		}
		if fixture.ClosureReason == nil {
			fixture.ClosureReason = stringPointer(ClosureReasonOther)
		}
		if fixture.ClosedAt == nil {
			fixture.ClosedAt = timePointer(testNow)
		}
	}

	var stored caseRow
	err := db.Raw(`
		INSERT INTO cases (title, status, severity, detection_id, assignee_user_id,
		                   outcome, closure_reason, conclusion, first_event_at, last_event_at,
		                   created_at, closed_at, closed_by, previous_case_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING id::text AS id, case_number, title, status, severity, detection_id,
		          assignee_user_id::text AS assignee_user_id, first_event_at, last_event_at,
		          created_at, version`,
		fixture.Title, fixture.Status, fixture.Severity, fixture.DetectionID,
		fixture.AssigneeID, fixture.Outcome, fixture.ClosureReason, fixture.Conclusion,
		fixture.FirstEventAt, fixture.LastEventAt, fixture.CreatedAt,
		fixture.ClosedAt, fixture.ClosedBy, fixture.PreviousCaseID,
	).Scan(&stored).Error
	if err != nil {
		t.Fatalf("insert case %q: %v", fixture.Title, err)
	}
	return stored
}

func stringPointer(value string) *string {
	return &value
}

func caseIDs(page CasePage) []string {
	ids := make([]string, len(page.Items))
	for index, item := range page.Items {
		ids[index] = item.ID
	}
	return ids
}

func TestListEveryFilter(t *testing.T) {
	service, db := newTestService(t, 50)
	alice := createUser(t, db, "alice@example.com", "ANALYST")
	bob := createUser(t, db, "bob@example.com", "ANALYST")

	open := insertCase(t, db, caseFixture{
		Title: "Alpha breach", Status: StatusOpen, Severity: string(alerts.SeverityHigh),
		DetectionID: "det-a", AssigneeID: &alice,
		LastEventAt: testNow.Add(-time.Hour), CreatedAt: testNow.Add(-3 * time.Hour),
	})
	inProgress := insertCase(t, db, caseFixture{
		Title: "Beta scan", Status: StatusInProgress, Severity: string(alerts.SeverityMedium),
		DetectionID: "det-b", AssigneeID: &bob, Outcome: stringPointer("MALICIOUS"),
		LastEventAt: testNow.Add(-2 * time.Hour), CreatedAt: testNow.Add(-2 * time.Hour),
	})
	closedAt := testNow.Add(-30 * time.Minute)
	closed := insertCase(t, db, caseFixture{
		Title: "Gamma login", Status: StatusClosed, Severity: string(alerts.SeverityLow),
		DetectionID: "det-a", Outcome: stringPointer("ACCEPTED"),
		LastEventAt: testNow.Add(-3 * time.Hour), CreatedAt: testNow.Add(-time.Hour),
		ClosedAt: &closedAt,
	})

	tests := []struct {
		name   string
		filter ListFilter
		want   []caseRow
	}{
		{"status", ListFilter{Statuses: []string{StatusOpen, StatusInProgress}}, []caseRow{open, inProgress}},
		{"scope mine", ListFilter{Scope: ScopeMine}, []caseRow{open}},
		{"scope unassigned", ListFilter{Scope: ScopeUnassigned}, []caseRow{closed}},
		{"assignee", ListFilter{AssigneeIDs: []string{bob}}, []caseRow{inProgress}},
		{"severity", ListFilter{Severities: []string{string(alerts.SeverityLow)}}, []caseRow{closed}},
		{"detection", ListFilter{DetectionIDs: []string{"det-a"}}, []caseRow{open, closed}},
		{"outcome", ListFilter{Outcomes: []string{"ACCEPTED"}}, []caseRow{closed}},
		{"query prefix", ListFilter{Query: "Alpha"}, []caseRow{open}},
		{"query case number", ListFilter{Query: strconv.FormatInt(closed.CaseNumber, 10)}, []caseRow{closed}},
		{
			"last event range",
			ListFilter{
				From: timePointer(testNow.Add(-90 * time.Minute)), To: timePointer(testNow),
				TimeField: TimeFieldLastEventAt,
			},
			[]caseRow{open},
		},
		{
			"created range",
			ListFilter{
				From: timePointer(testNow.Add(-150 * time.Minute)), To: timePointer(testNow.Add(-90 * time.Minute)),
				TimeField: TimeFieldCreatedAt,
			},
			[]caseRow{inProgress},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			filter := test.filter
			filter.Limit = intPointer(MaxListLimit)
			page, err := service.List(context.Background(), alice, filter)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			want := make([]string, len(test.want))
			for index, stored := range test.want {
				want[index] = stored.ID
			}
			if got := caseIDs(page); !slices.Equal(got, want) {
				t.Errorf("case ids = %v, want %v", got, want)
			}
			if page.NextCursor != nil {
				t.Errorf("next cursor = %q, want nil for one page", *page.NextCursor)
			}
		})
	}

	all, err := service.List(context.Background(), alice, ListFilter{Limit: intPointer(MaxListLimit)})
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	if len(all.Items) != 3 {
		t.Fatalf("default list returned %d items, want 3", len(all.Items))
	}
	if got, want := caseIDs(all), []string{open.ID, inProgress.ID, closed.ID}; !slices.Equal(got, want) {
		t.Errorf("default order = %v, want last event descending %v", got, want)
	}
	if all.Items[0].Assignee == nil || all.Items[0].Assignee.DisplayName != "alice@example.com" {
		t.Errorf("assignee = %+v, want alice with her display name", all.Items[0].Assignee)
	}
	if all.Items[1].Assignee == nil || all.Items[1].Assignee.ID != bob {
		t.Errorf("assignee = %+v, want bob", all.Items[1].Assignee)
	}
	if all.Items[2].Assignee != nil {
		t.Errorf("unassigned case has assignee %+v, want null", all.Items[2].Assignee)
	}
	if all.Items[0].Outcome != nil || all.Items[2].ClosedAt == nil {
		t.Errorf("nullable fields did not survive the read: outcome %v, closedAt %v",
			all.Items[0].Outcome, all.Items[2].ClosedAt)
	}
}

func TestListSortsPaginate(t *testing.T) {
	service, db := newTestService(t, 50)
	inserted := make([]caseRow, 5)
	for index := range inserted {
		inserted[index] = insertCase(t, db, caseFixture{
			Title:       "Case " + strconv.Itoa(index+1),
			LastEventAt: testNow.Add(-time.Duration(index+1) * time.Hour),
			CreatedAt:   testNow.Add(-time.Duration(index+1) * time.Hour),
		})
	}
	wantLastEvent := []string{inserted[0].ID, inserted[1].ID, inserted[2].ID, inserted[3].ID, inserted[4].ID}
	wantCreated := []string{inserted[4].ID, inserted[3].ID, inserted[2].ID, inserted[1].ID, inserted[0].ID}

	tests := []struct {
		name string
		sort string
		want []string
	}{
		{"lastEventAt:desc", SortLastEventAtDesc, wantLastEvent},
		{"createdAt:asc", SortCreatedAtAsc, wantCreated},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			filter := ListFilter{Sort: test.sort, Limit: intPointer(2)}
			var pages [][]string
			for {
				page, err := service.List(context.Background(), "", filter)
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				pages = append(pages, caseIDs(page))
				if page.NextCursor == nil {
					break
				}
				filter.Cursor = *page.NextCursor
			}
			if len(pages) != 3 {
				t.Fatalf("got %d pages, want 3 (2+2+1)", len(pages))
			}
			if got := slices.Concat(pages...); !slices.Equal(got, test.want) {
				t.Errorf("paged order = %v, want %v", got, test.want)
			}
			if len(pages[2]) != 1 {
				t.Errorf("last page holds %d items, want 1", len(pages[2]))
			}
		})
	}
}

func TestListOldestWaitingFirst(t *testing.T) {
	service, db := newTestService(t, 50)
	first := insertCase(t, db, caseFixture{Title: "09:00", CreatedAt: testNow.Add(-3 * time.Hour)})
	second := insertCase(t, db, caseFixture{Title: "10:00", CreatedAt: testNow.Add(-2 * time.Hour)})
	third := insertCase(t, db, caseFixture{Title: "11:00", CreatedAt: testNow.Add(-time.Hour)})

	filter := ListFilter{Statuses: []string{StatusOpen}, Sort: SortCreatedAtAsc, Limit: intPointer(2)}
	firstPage, err := service.List(context.Background(), "", filter)
	if err != nil {
		t.Fatalf("list first page: %v", err)
	}
	if got, want := caseIDs(firstPage), []string{first.ID, second.ID}; !slices.Equal(got, want) {
		t.Errorf("first page = %v, want %v", got, want)
	}
	if firstPage.NextCursor == nil {
		t.Fatalf("first page has no next cursor")
	}

	filter.Cursor = *firstPage.NextCursor
	secondPage, err := service.List(context.Background(), "", filter)
	if err != nil {
		t.Fatalf("list second page: %v", err)
	}
	if got, want := caseIDs(secondPage), []string{third.ID}; !slices.Equal(got, want) {
		t.Errorf("second page = %v, want %v", got, want)
	}
	if secondPage.NextCursor != nil {
		t.Errorf("next cursor = %q, want nil after the last case", *secondPage.NextCursor)
	}
}

func TestListItemCarriesLastActivity(t *testing.T) {
	service, db := newTestService(t, 50)
	_, _, opened := openAlertCase(t, service, db, "brute-force", "Last activity")
	activityAt := time.Date(2026, 11, 16, 10, 0, 0, 123456000, time.UTC)
	if err := db.Exec(
		"UPDATE cases SET last_activity_at = ? WHERE id = ?", activityAt, opened.ID,
	).Error; err != nil {
		t.Fatalf("set last activity: %v", err)
	}

	page, err := service.List(context.Background(), "", ListFilter{
		Statuses: []string{StatusOpen}, Limit: intPointer(1),
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("got %d items, want 1", len(page.Items))
	}
	detail, err := service.Get(context.Background(), "", opened.ID)
	if err != nil {
		t.Fatalf("get detail: %v", err)
	}
	if !page.Items[0].LastActivityAt.Equal(activityAt) {
		t.Errorf("list item last activity = %v, want %v", page.Items[0].LastActivityAt, activityAt)
	}
	if !page.Items[0].LastActivityAt.Equal(detail.LastActivityAt) {
		t.Errorf("list item last activity = %v, detail = %v, want equal",
			page.Items[0].LastActivityAt, detail.LastActivityAt)
	}
}

func TestListRejectsCursorFromOtherFilters(t *testing.T) {
	service, db := newTestService(t, 50)
	insertCase(t, db, caseFixture{Title: "One"})
	insertCase(t, db, caseFixture{Title: "Two", LastEventAt: testNow.Add(-2 * time.Hour)})

	page, err := service.List(context.Background(), "", ListFilter{
		Statuses: []string{StatusOpen}, Sort: SortLastEventAtDesc, Limit: intPointer(1),
	})
	if err != nil {
		t.Fatalf("list first page: %v", err)
	}
	if page.NextCursor == nil {
		t.Fatalf("first page has no next cursor")
	}

	_, err = service.List(context.Background(), "", ListFilter{
		Statuses: []string{StatusClosed}, Sort: SortLastEventAtDesc, Limit: intPointer(1), Cursor: *page.NextCursor,
	})
	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("reused cursor error = %v, want ErrInvalidCursor", err)
	}
}

func TestListRejectsTamperedCursor(t *testing.T) {
	service, db := newTestService(t, 50)
	insertCase(t, db, caseFixture{Title: "One", LastEventAt: testNow.Add(-time.Hour)})
	insertCase(t, db, caseFixture{Title: "Two", LastEventAt: testNow.Add(-2 * time.Hour)})

	page, err := service.List(context.Background(), "", ListFilter{Limit: intPointer(1)})
	if err != nil {
		t.Fatalf("list first page: %v", err)
	}
	if page.NextCursor == nil {
		t.Fatalf("first page has no next cursor")
	}

	t.Run("flipped byte", func(t *testing.T) {
		cursor := flipFirstByte(*page.NextCursor)
		_, err := service.List(context.Background(), "", ListFilter{Limit: intPointer(1), Cursor: cursor})
		if !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("tampered cursor error = %v, want ErrInvalidCursor", err)
		}
	})

	t.Run("non UUID id", func(t *testing.T) {
		payload := decodeCursorPayload(t, *page.NextCursor)
		payload.ID = "not-a-uuid"
		cursor := encodeCursorPayload(t, payload)
		_, err := service.List(context.Background(), "", ListFilter{Limit: intPointer(1), Cursor: cursor})
		if !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("tampered cursor error = %v, want ErrInvalidCursor", err)
		}
	})
}

func TestListTimeRangeOnlyWhenSent(t *testing.T) {
	service, db := newTestService(t, 50)
	oldEvent := testNow.Add(-30 * 24 * time.Hour)
	stale := insertCase(t, db, caseFixture{
		Title: "Stale open", Status: StatusOpen,
		FirstEventAt: oldEvent, LastEventAt: oldEvent, CreatedAt: oldEvent,
	})

	withoutRange, err := service.List(context.Background(), "", ListFilter{
		Statuses: []string{StatusOpen}, Limit: intPointer(MaxListLimit),
	})
	if err != nil {
		t.Fatalf("list without range: %v", err)
	}
	if got := caseIDs(withoutRange); !slices.Equal(got, []string{stale.ID}) {
		t.Errorf("open queue = %v, want the stale case %q", got, stale.ID)
	}

	withRange, err := service.List(context.Background(), "", ListFilter{
		Statuses: []string{StatusOpen}, Limit: intPointer(MaxListLimit),
		From: timePointer(testNow.Add(-24 * time.Hour)), To: timePointer(testNow),
		TimeField: TimeFieldLastEventAt,
	})
	if err != nil {
		t.Fatalf("list with range: %v", err)
	}
	if len(withRange.Items) != 0 {
		t.Errorf("range returned %d cases, want none", len(withRange.Items))
	}

	withUpperBound, err := service.List(context.Background(), "", ListFilter{
		Statuses: []string{StatusOpen}, Limit: intPointer(MaxListLimit),
		To: timePointer(oldEvent.Add(time.Hour)), TimeField: TimeFieldLastEventAt,
	})
	if err != nil {
		t.Fatalf("list with an upper bound only: %v", err)
	}
	if got := caseIDs(withUpperBound); !slices.Equal(got, []string{stale.ID}) {
		t.Errorf("upper bound only = %v, want the stale case %q", got, stale.ID)
	}

	beforeStale, err := service.List(context.Background(), "", ListFilter{
		Statuses: []string{StatusOpen}, Limit: intPointer(MaxListLimit),
		To: timePointer(oldEvent), TimeField: TimeFieldLastEventAt,
	})
	if err != nil {
		t.Fatalf("list before the stale case: %v", err)
	}
	if len(beforeStale.Items) != 0 {
		t.Errorf("upper bound before the stale case returned %d cases, want none", len(beforeStale.Items))
	}
}

func TestListRejectsWhitespaceOnlyQuery(t *testing.T) {
	service, _ := newTestService(t, 50)

	_, err := service.List(context.Background(), "", ListFilter{
		Query: "   ", Limit: intPointer(MaxListLimit),
	})
	expectValidationError(t, err, "q")
}

func TestListCursorUsesRelativeExpressions(t *testing.T) {
	service, db := newTestService(t, 50)
	insertCase(t, db, caseFixture{Title: "One", LastEventAt: testNow.Add(-time.Hour)})
	insertCase(t, db, caseFixture{Title: "Two", LastEventAt: testNow.Add(-2 * time.Hour)})

	from := testNow.Add(-24 * time.Hour)
	filter := ListFilter{
		FromExpression: "now-24h", ToExpression: "now",
		From: &from, To: timePointer(testNow), Limit: intPointer(1),
	}
	page, err := service.List(context.Background(), "", filter)
	if err != nil {
		t.Fatalf("list first page: %v", err)
	}
	if page.NextCursor == nil {
		t.Fatalf("first page has no next cursor")
	}

	// The next request resolves the same expressions a second later.
	filter.From = timePointer(from.Add(time.Second))
	filter.To = timePointer(testNow.Add(time.Second))
	filter.Cursor = *page.NextCursor
	if _, err := service.List(context.Background(), "", filter); err != nil {
		t.Fatalf("list second page of a relative range: %v", err)
	}
}

func TestListTitleMetacharactersMatchLiterally(t *testing.T) {
	service, db := newTestService(t, 50)
	percent := insertCase(t, db, caseFixture{Title: "100% CPU"})
	plain := insertCase(t, db, caseFixture{Title: "100 CPU"})
	underscore := insertCase(t, db, caseFixture{Title: "user_login"})
	other := insertCase(t, db, caseFixture{Title: "userxlogin"})

	tests := []struct {
		query string
		want  string
	}{
		{"100%", percent.ID},
		{"100 C", plain.ID},
		{"user_", underscore.ID},
		{"userx", other.ID},
	}
	for _, test := range tests {
		page, err := service.List(context.Background(), "", ListFilter{Query: test.query, Limit: intPointer(MaxListLimit)})
		if err != nil {
			t.Fatalf("list %q: %v", test.query, err)
		}
		if got := caseIDs(page); !slices.Equal(got, []string{test.want}) {
			t.Errorf("query %q returned %v, want only %q", test.query, got, test.want)
		}
	}
}

func TestQueueReadsWithoutStatusUseAnIndex(t *testing.T) {
	_, db := newTestService(t, 50)
	// A realistic queue volume, so the planner weighs the sort it avoids
	// instead of just scanning a handful of rows.
	insertBulkCases(t, db, 2000, StatusOpen, testNow)
	if err := db.Exec("ANALYZE cases").Error; err != nil {
		t.Fatalf("analyze cases: %v", err)
	}

	tests := []struct {
		name   string
		filter ListFilter
		index  string
	}{
		{
			name: "all tab by last event",
			filter: ListFilter{
				Scope: ScopeAll, Sort: SortLastEventAtDesc,
				From: timePointer(testNow.Add(-24 * time.Hour)), Limit: intPointer(50),
			},
			index: "cases_last_event_idx",
		},
		{
			name:   "oldest first by created",
			filter: ListFilter{Sort: SortCreatedAtAsc, Limit: intPointer(50)},
			index:  "cases_created_idx",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Exec("SET LOCAL enable_seqscan = off").Error; err != nil {
					return err
				}
				statement, arguments, err := listQuery(normalizeFilter(test.filter), "", nil)
				if err != nil {
					return err
				}
				var plan []string
				if err := tx.Raw("EXPLAIN "+statement, arguments...).Scan(&plan).Error; err != nil {
					return err
				}
				joined := strings.Join(plan, "\n")
				if !strings.Contains(joined, test.index) {
					t.Errorf("plan does not use %s:\n%s", test.index, joined)
				}
				for _, line := range plan {
					node := strings.TrimLeft(strings.TrimSpace(line), "-> ")
					if strings.HasPrefix(node, "Sort") || strings.HasPrefix(node, "Incremental Sort") {
						t.Errorf("plan sorts the cases read:\n%s", joined)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("explain %s: %v", test.name, err)
			}
		})
	}
}

func TestOpenTabsUseOpenCaseIndexes(t *testing.T) {
	_, db := newTestService(t, 50)
	// Most rows closed, as in production, so the planner weighs the partial
	// indexes instead of just scanning a handful of open rows.
	insertBulkCases(t, db, 2000, StatusClosed, testNow)
	insertBulkCases(t, db, 100, StatusOpen, testNow)
	insertBulkCases(t, db, 100, StatusInProgress, testNow)
	if err := db.Exec("ANALYZE cases").Error; err != nil {
		t.Fatalf("analyze cases: %v", err)
	}

	tests := []struct {
		name   string
		filter ListFilter
		index  string
	}{
		{
			name: "open tab oldest first",
			filter: ListFilter{
				Statuses: []string{StatusOpen}, Sort: SortCreatedAtAsc, Limit: intPointer(50),
			},
			index: "cases_open_created_idx",
		},
		{
			name: "in progress tab by last event",
			filter: ListFilter{
				Statuses: []string{StatusInProgress}, Sort: SortLastEventAtDesc, Limit: intPointer(50),
			},
			index: "cases_open_last_event_idx",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan, err := explainListPlan(db, test.filter)
			if err != nil {
				t.Fatalf("explain %s: %v", test.name, err)
			}
			joined := strings.Join(plan, "\n")
			if !strings.Contains(joined, test.index) {
				t.Errorf("plan does not use %s:\n%s", test.index, joined)
			}
			for _, line := range plan {
				node := strings.TrimLeft(strings.TrimSpace(line), "-> ")
				if strings.HasPrefix(node, "Sort") || strings.HasPrefix(node, "Incremental Sort") {
					t.Errorf("plan sorts the cases read:\n%s", joined)
				}
			}
		})
	}
}

func TestClosedTabByClosedAtUsesClosedAtIndex(t *testing.T) {
	_, db := newTestService(t, 50)
	// Recent open work sits at the top of the last-event order, so scanning
	// that index for the closed range would wade through it first.
	insertBulkCases(t, db, 2000, StatusClosed, testNow.Add(-24*time.Hour))
	insertBulkCases(t, db, 4000, StatusOpen, testNow)
	if err := db.Exec("ANALYZE cases").Error; err != nil {
		t.Fatalf("analyze cases: %v", err)
	}

	plan, err := explainListPlan(db, ListFilter{
		Statuses:  []string{StatusClosed},
		TimeField: TimeFieldClosedAt,
		From:      timePointer(testNow.Add(-26 * time.Hour)),
		Sort:      SortLastEventAtDesc,
		Limit:     intPointer(50),
	})
	if err != nil {
		t.Fatalf("explain closed tab: %v", err)
	}
	joined := strings.Join(plan, "\n")
	if !strings.Contains(joined, "cases_closed_at_idx") {
		t.Errorf("plan does not use cases_closed_at_idx:\n%s", joined)
	}
}

func TestOpenTabPlanUnderGenericPlans(t *testing.T) {
	_, db := newTestService(t, 50)
	// Mostly closed rows, so the planner weighs the partial indexes instead of
	// just scanning a handful of open ones.
	insertBulkCases(t, db, 2000, StatusClosed, testNow.Add(-24*time.Hour))
	insertBulkCases(t, db, 4000, StatusOpen, testNow)
	if err := db.Exec("ANALYZE cases").Error; err != nil {
		t.Fatalf("analyze cases: %v", err)
	}

	tests := []struct {
		name   string
		filter ListFilter
		index  string
	}{
		{
			name: "open tab oldest first",
			filter: ListFilter{
				Statuses: []string{StatusOpen}, Sort: SortCreatedAtAsc, Limit: intPointer(50),
			},
			index: "cases_open_created_idx",
		},
		{
			name: "closed tab by close time",
			filter: ListFilter{
				Statuses:  []string{StatusClosed},
				TimeField: TimeFieldClosedAt,
				From:      timePointer(testNow.Add(-26 * time.Hour)),
				To:        timePointer(testNow),
				Sort:      SortLastEventAtDesc,
				Limit:     intPointer(50),
			},
			index: "cases_closed_at_idx",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan, err := explainGenericListPlan(db, test.filter)
			if err != nil {
				t.Fatalf("explain %s: %v", test.name, err)
			}
			joined := strings.Join(plan, "\n")
			if !strings.Contains(joined, test.index) {
				t.Errorf("generic plan does not use %s:\n%s", test.index, joined)
			}
		})
	}
}

// explainGenericListPlan explains the statement listQuery builds under a
// forced generic plan, the plan a cached prepared statement may switch to
// after five executions.
func explainGenericListPlan(db *gorm.DB, filter ListFilter) ([]string, error) {
	body, arguments, err := numberedListStatement(filter)
	if err != nil {
		return nil, err
	}
	var plan []string
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL plan_cache_mode = force_generic_plan").Error; err != nil {
			return err
		}
		if err := tx.Exec("PREPARE open_tab_plan AS " + body).Error; err != nil {
			return err
		}
		if err := tx.Raw("EXPLAIN EXECUTE open_tab_plan(" + arguments + ")").Scan(&plan).Error; err != nil {
			return err
		}
		return tx.Exec("DEALLOCATE open_tab_plan").Error
	})
	return plan, err
}

// numberedListStatement renders a list statement as PREPARE takes it: numbered
// placeholders, and the arguments as the text literals EXPLAIN EXECUTE takes.
func numberedListStatement(filter ListFilter) (string, string, error) {
	statement, arguments, err := listQuery(normalizeFilter(filter), "", nil)
	if err != nil {
		return "", "", err
	}

	parts := strings.Split(statement, "?")
	if len(parts) != len(arguments)+1 {
		return "", "", fmt.Errorf("list statement has %d placeholders for %d arguments",
			len(parts)-1, len(arguments))
	}

	var body strings.Builder
	literals := make([]string, 0, len(arguments))
	placeholder := 0
	body.WriteString(parts[0])
	for index, argument := range arguments {
		if values, isList := argument.([]string); isList {
			body.WriteByte('(')
			for valueIndex, value := range values {
				if valueIndex > 0 {
					body.WriteString(", ")
				}
				placeholder++
				_, _ = fmt.Fprintf(&body, "$%d", placeholder)
				literals = append(literals, sqlLiteral(value))
			}
			if len(values) == 0 {
				body.WriteString("NULL")
			}
			body.WriteByte(')')
		} else {
			placeholder++
			_, _ = fmt.Fprintf(&body, "$%d", placeholder)
			literals = append(literals, sqlLiteral(argument))
		}
		body.WriteString(parts[index+1])
	}
	return body.String(), strings.Join(literals, ", "), nil
}

// sqlLiteral renders one list argument as a SQL text literal.
func sqlLiteral(argument any) string {
	switch value := argument.(type) {
	case string:
		return "'" + strings.ReplaceAll(value, "'", "''") + "'"
	case time.Time:
		return "'" + value.UTC().Format(time.RFC3339Nano) + "'"
	default:
		return fmt.Sprint(value)
	}
}

// explainListPlan explains the statement listQuery builds inside a
// transaction that disables sequential scans.
func explainListPlan(db *gorm.DB, filter ListFilter) ([]string, error) {
	var plan []string
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL enable_seqscan = off").Error; err != nil {
			return err
		}
		statement, arguments, err := listQuery(normalizeFilter(filter), "", nil)
		if err != nil {
			return err
		}
		return tx.Raw("EXPLAIN "+statement, arguments...).Scan(&plan).Error
	})
	return plan, err
}

func TestCaseSummaryJSONShape(t *testing.T) {
	service, db := newTestService(t, 50)
	inserted := insertCase(t, db, caseFixture{Title: "Shape"})

	page, err := service.List(context.Background(), "", ListFilter{Limit: intPointer(1)})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("got %d items, want 1", len(page.Items))
	}
	encoded, err := json.Marshal(page.Items[0])
	if err != nil {
		t.Fatalf("encode summary: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	want := []string{
		"assignee", "caseNumber", "closedAt", "closureReason", "createdAt",
		"firstEventAt", "id", "lastActivityAt", "lastEventAt", "outcome", "severity",
		"status", "title", "version",
	}
	gotKeys := make([]string, 0, len(fields))
	for key := range fields {
		gotKeys = append(gotKeys, key)
	}
	slices.Sort(gotKeys)
	if !slices.Equal(gotKeys, want) {
		t.Errorf("summary JSON keys = %v, want %v", gotKeys, want)
	}
	if fields["id"] != inserted.ID || fields["assignee"] != nil || fields["outcome"] != nil {
		t.Errorf("summary JSON = %s, want id %q with null assignee and outcome", encoded, inserted.ID)
	}
}

func TestTransitionTable(t *testing.T) {
	allowed := []Transition{
		{From: StatusOpen, To: StatusInProgress, Trigger: TriggerAssign},
		{From: StatusOpen, To: StatusClosed, Trigger: TriggerClose},
		{From: StatusInProgress, To: StatusClosed, Trigger: TriggerClose},
	}
	for _, from := range []string{StatusOpen, StatusInProgress, StatusClosed} {
		for _, to := range []string{StatusOpen, StatusInProgress, StatusClosed} {
			for _, trigger := range []string{TriggerAssign, TriggerClose} {
				got := transitionAllowed(from, to, trigger)
				want := slices.Contains(allowed, Transition{From: from, To: to, Trigger: trigger})
				if got != want {
					t.Errorf("transitionAllowed(%s, %s, %s) = %t, want %t", from, to, trigger, got, want)
				}
			}
		}
	}
}

func TestValidateListFilter(t *testing.T) {
	assignees := make([]string, MaxFilterValues)
	for index := range assignees {
		assignees[index] = fmt.Sprintf("00000000-0000-0000-0000-%012d", index)
	}
	detections := make([]string, MaxFilterValues+1)
	for index := range detections {
		detections[index] = fmt.Sprintf("detection-%d", index)
	}
	validAssignee := "6f9619ff-8b86-d011-b42d-00cf4fc964ff"
	from := testNow.Add(-time.Hour)
	tests := []struct {
		name      string
		filter    ListFilter
		parameter string
	}{
		{"valid", ListFilter{
			Statuses: []string{StatusOpen}, Scope: ScopeMine, AssigneeIDs: []string{validAssignee},
			Severities: []string{string(alerts.SeverityHigh)}, DetectionIDs: []string{"brute-force"},
			Outcomes: []string{"ACCEPTED"}, Query: "alpha", From: &from, To: timePointer(testNow),
			TimeField: TimeFieldCreatedAt, Sort: SortCreatedAtAsc, Limit: intPointer(MaxListLimit),
		}, ""},
		{"status outside the allowlist", ListFilter{Statuses: []string{"open"}, Limit: intPointer(50)}, "status"},
		{"empty status item", ListFilter{Statuses: []string{StatusOpen, ""}, Limit: intPointer(50)}, "status"},
		{"huge repeated status list", ListFilter{Statuses: slices.Repeat([]string{StatusOpen}, 70000), Limit: intPointer(50)}, "status"},
		{"scope outside the allowlist", ListFilter{Scope: "team", Limit: intPointer(50)}, "scope"},
		{"too many assignees", ListFilter{AssigneeIDs: slices.Repeat([]string{validAssignee}, MaxFilterValues+1), Limit: intPointer(50)}, "assignee"},
		{"assignees at the limit", ListFilter{AssigneeIDs: assignees, Limit: intPointer(50)}, ""},
		{"repeated assignee", ListFilter{AssigneeIDs: []string{validAssignee, validAssignee}, Limit: intPointer(50)}, "assignee"},
		{"assignee not a UUID", ListFilter{AssigneeIDs: []string{"alice"}, Limit: intPointer(50)}, "assignee"},
		{"repeated severity", ListFilter{Severities: []string{"HIGH", "HIGH"}, Limit: intPointer(50)}, "severity"},
		{"too many detections", ListFilter{DetectionIDs: detections, Limit: intPointer(50)}, "detection"},
		{"detection outside the pattern", ListFilter{DetectionIDs: []string{"Bad_ID"}, Limit: intPointer(50)}, "detection"},
		{"too many outcomes", ListFilter{Outcomes: slices.Repeat([]string{"MALICIOUS"}, MaxFilterValues+1), Limit: intPointer(50)}, "outcome"},
		{"NUL query", ListFilter{Query: "\x00", Limit: intPointer(50)}, "q"},
		{"embedded NUL query", ListFilter{Query: "a\x00b", Limit: intPointer(50)}, "q"},
		{"invalid UTF-8 query", ListFilter{Query: "\xff", Limit: intPointer(50)}, "q"},
		{"query too long", ListFilter{Query: strings.Repeat("é", MaxQueryRunes+1), Limit: intPointer(50)}, "q"},
		{"numeric query overflows int64", ListFilter{Query: "99999999999999999999", Limit: intPointer(50)}, "q"},
		{"limit below one", ListFilter{Limit: intPointer(0)}, "limit"},
		{"limit above the maximum", ListFilter{Limit: intPointer(MaxListLimit + 1)}, "limit"},
		{"from after to", ListFilter{From: timePointer(testNow), To: timePointer(testNow.Add(-time.Hour)), Limit: intPointer(50)}, "from"},
		{"timeField outside the allowlist", ListFilter{TimeField: "updatedAt", Limit: intPointer(50)}, "timeField"},
		{"sort outside the allowlist", ListFilter{Sort: "createdAt:desc", Limit: intPointer(50)}, "sort"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateListFilter(test.filter)
			if test.parameter == "" {
				if err != nil {
					t.Fatalf("ValidateListFilter: %v", err)
				}
				return
			}
			expectValidationError(t, err, test.parameter)
		})
	}
}

func timePointer(value time.Time) *time.Time {
	return &value
}

func intPointer(value int) *int {
	return &value
}

// expectValidationError checks that err is a ValidationError naming parameter.
func expectValidationError(t *testing.T, err error, parameter string) {
	t.Helper()
	var validation ValidationError
	if !errors.As(err, &validation) || validation.Parameter != parameter {
		t.Fatalf("error = %v, want ValidationError naming %s", err, parameter)
	}
}

func TestListRejectsOversizedCursor(t *testing.T) {
	service, db := newTestService(t, 50)
	insertCase(t, db, caseFixture{Title: "One"})

	_, err := service.List(context.Background(), "", ListFilter{
		Cursor: strings.Repeat("a", MaxCursorBytes+1),
		Limit:  intPointer(50),
	})
	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("oversized cursor error = %v, want ErrInvalidCursor", err)
	}
	expectValidationError(t, err, "cursor")
}

func flipFirstByte(cursor string) string {
	replacement := byte('A')
	if cursor[0] == 'A' {
		replacement = 'B'
	}
	return string(replacement) + cursor[1:]
}

func decodeCursorPayload(t *testing.T, cursor string) testCursorPayload {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		t.Fatalf("decode cursor: %v", err)
	}
	var payload testCursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		t.Fatalf("unmarshal cursor: %v", err)
	}
	return payload
}

// alertFixture describes one alerts row to insert.
type alertFixture struct {
	DetectionID      string
	DetectionVersion string
	Summary          string
	Severity         alerts.Severity
	Status           string
	FirstEventAt     time.Time
	LastEventAt      time.Time
	EvidenceCount    int
	OccurrenceCount  int
}

func insertAlertRecord(t *testing.T, db *gorm.DB, fixture alertFixture) string {
	t.Helper()
	if fixture.DetectionVersion == "" {
		fixture.DetectionVersion = "1.0.0"
	}
	if fixture.Severity == "" {
		fixture.Severity = alerts.SeverityHigh
	}
	if fixture.Status == "" {
		fixture.Status = "OPEN"
	}
	if fixture.EvidenceCount == 0 {
		fixture.EvidenceCount = 1
	}
	if fixture.OccurrenceCount == 0 {
		fixture.OccurrenceCount = 1
	}
	if fixture.FirstEventAt.IsZero() {
		fixture.FirstEventAt = testFirstEventAt
	}
	if fixture.LastEventAt.IsZero() {
		fixture.LastEventAt = fixture.FirstEventAt
	}

	var alertID string
	err := db.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, first_event_at,
		                    last_event_at, evidence_count, occurrence_count)
		VALUES (?, ?, gen_random_uuid()::text, 1, '{}'::jsonb, '{}'::jsonb, ?, ?, ?, ?, ?, ?, ?)
		RETURNING id::text AS id`,
		fixture.DetectionID, fixture.DetectionVersion, fixture.Summary,
		string(fixture.Severity), fixture.Status, fixture.FirstEventAt, fixture.LastEventAt,
		fixture.EvidenceCount, fixture.OccurrenceCount,
	).Scan(&alertID).Error
	if err != nil {
		t.Fatalf("insert alert %q: %v", fixture.Summary, err)
	}
	return alertID
}

func linkCaseAlert(t *testing.T, db *gorm.DB, caseID, alertID string) {
	t.Helper()
	if err := db.Exec(
		"INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)", caseID, alertID,
	).Error; err != nil {
		t.Fatalf("link alert %q to case %q: %v", alertID, caseID, err)
	}
}

// insertEvidence stores one alert_evidence row and returns its source key hash.
func insertEvidence(t *testing.T, db *gorm.DB, alertID, documentID string, eventTime time.Time) []byte {
	t.Helper()
	hash := sha256.Sum256([]byte(documentID + eventTime.Format(time.RFC3339Nano)))
	err := db.Exec(`
		INSERT INTO alert_evidence (alert_id, source_key_hash, fetcher_instance_id,
		                            source_index, document_id, event_time)
		VALUES (?, ?, 'fetcher-1', 'logs', ?, ?)`,
		alertID, hash[:], documentID, eventTime).Error
	if err != nil {
		t.Fatalf("insert evidence %q: %v", documentID, err)
	}
	return hash[:]
}

// createTestDataset registers a dataset and the partitions the cache rows need.
func createTestDataset(t *testing.T, db *gorm.DB, name string) {
	t.Helper()
	err := db.Exec(`
		INSERT INTO datasets (name, pipeline_id, retention, allowed_lateness)
		VALUES (?, 'test-pipeline', interval '30 days', interval '0')
		ON CONFLICT (name) DO NOTHING`, name).Error
	if err != nil {
		t.Fatalf("insert dataset %q: %v", name, err)
	}
	listPartition := "dataset_events_" + name
	statement := fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS "%s" PARTITION OF dataset_events FOR VALUES IN ('%s') PARTITION BY RANGE (event_time)`,
		listPartition, name,
	)
	if err := db.Exec(statement).Error; err != nil {
		t.Fatalf("create dataset %q partition: %v", name, err)
	}
	dayPartition := listPartition + "_day"
	statement = fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS "%s" PARTITION OF "%s" FOR VALUES FROM ('2026-11-01') TO ('2026-12-01')`,
		dayPartition, listPartition,
	)
	if err := db.Exec(statement).Error; err != nil {
		t.Fatalf("create day partition of %q: %v", name, err)
	}
}

func insertDatasetEvent(t *testing.T, db *gorm.DB, dataset string, eventTime time.Time, hash []byte, event string) {
	t.Helper()
	err := db.Exec(`
		INSERT INTO dataset_events (dataset, event_time, source_key_hash, fetcher_instance_id,
		                            source_index, document_id, class_uid, activity_id, type_uid,
		                            event, pipeline_run_id)
		VALUES (?, ?, ?, 'fetcher-1', 'logs', 'doc-1', 3002, 1, 300201, ?, 'run-1')`,
		dataset, eventTime, hash, []byte(event)).Error
	if err != nil {
		t.Fatalf("insert dataset event in %q: %v", dataset, err)
	}
}

// insertCaseAudit stores one case audit row with a chosen time and changes.
func insertCaseAudit(t *testing.T, db *gorm.DB, caseID, eventName, actorType string, actorID *string, at time.Time, changes map[string]any) string {
	t.Helper()
	var encoded []byte
	if changes != nil {
		var err error
		encoded, err = json.Marshal(changes)
		if err != nil {
			t.Fatalf("encode changes: %v", err)
		}
	}
	var auditID string
	err := db.Raw(`
		INSERT INTO audit_events (event_name, event_category, event_outcome, actor_type,
		                          actor_id, target_type, target_id, action, changes, created_at)
		VALUES (?, 'CASE', 'SUCCESS', ?, ?, 'CASE', ?, 'test', ?, ?)
		RETURNING id::text AS id`,
		eventName, actorType, actorID, caseID, encoded, at).Scan(&auditID).Error
	if err != nil {
		t.Fatalf("insert %s audit event: %v", eventName, err)
	}
	return auditID
}

// entryDetails decodes an activity entry's allowlisted details.
func entryDetails(t *testing.T, entry TimelineEntry) map[string]any {
	t.Helper()
	var details map[string]any
	if err := json.Unmarshal(entry.Details, &details); err != nil {
		t.Fatalf("decode entry details %s: %v", entry.Details, err)
	}
	return details
}

func timelineAll(t *testing.T, service *Service, caseID, kind string, limit int) []TimelineEntry {
	t.Helper()
	all := make([]TimelineEntry, 0)
	cursor := ""
	for pageNumber := 1; pageNumber <= 100; pageNumber++ {
		page, err := service.Timeline(context.Background(), "", caseID, kind, &limit, cursor)
		if err != nil {
			t.Fatalf("timeline page %d: %v", pageNumber, err)
		}
		all = append(all, page.Items...)
		if page.NextCursor == nil {
			return all
		}
		if len(page.Items) == 0 {
			t.Fatalf("timeline page %d is empty but carries a next cursor", pageNumber)
		}
		cursor = *page.NextCursor
	}
	t.Fatalf("timeline did not finish within 100 pages")
	return nil
}

func TestGetDetailByIDAndNumber(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")

	previous := insertCase(t, db, caseFixture{
		Title: "Previous", LastEventAt: testNow.Add(-24 * time.Hour), CreatedAt: testNow.Add(-24 * time.Hour),
	})
	closedAt := testNow.Add(-time.Minute)
	main := insertCase(t, db, caseFixture{
		Title: "Main", Status: StatusClosed, Severity: string(alerts.SeverityMedium),
		AssigneeID: &analyst, Outcome: stringPointer("ACCEPTED"),
		ClosureReason: stringPointer("DUPLICATE"), Conclusion: stringPointer("merged into 1"),
		ClosedAt: &closedAt, ClosedBy: &analyst, PreviousCaseID: &previous.ID,
	})
	firstChild := insertCase(t, db, caseFixture{Title: "Child one", PreviousCaseID: &main.ID})
	secondChild := insertCase(t, db, caseFixture{Title: "Child two", PreviousCaseID: &main.ID})

	for index := 1; index <= 2; index++ {
		alertID := insertAlertRecord(t, db, alertFixture{DetectionID: "det-1", Summary: "Alert " + strconv.Itoa(index)})
		linkCaseAlert(t, db, main.ID, alertID)
	}

	byID, err := service.Get(context.Background(), "", main.ID)
	if err != nil {
		t.Fatalf("Get by id: %v", err)
	}
	byNumber, err := service.Get(context.Background(), "", strconv.FormatInt(main.CaseNumber, 10))
	if err != nil {
		t.Fatalf("Get by number: %v", err)
	}
	for name, detail := range map[string]CaseDetail{"id": byID, "number": byNumber} {
		if detail.ID != main.ID || detail.CaseNumber != main.CaseNumber {
			t.Errorf("%s detail = %s/%d, want %s/%d",
				name, detail.ID, detail.CaseNumber, main.ID, main.CaseNumber)
		}
		if detail.Status != StatusClosed || detail.Outcome == nil || *detail.Outcome != "ACCEPTED" {
			t.Errorf("%s status/outcome = %q/%v, want CLOSED/ACCEPTED", name, detail.Status, detail.Outcome)
		}
		if detail.Assignee == nil || detail.Assignee.ID != analyst {
			t.Errorf("%s assignee = %+v, want %q", name, detail.Assignee, analyst)
		}
		if detail.ClosedBy == nil || detail.ClosedBy.ID != analyst {
			t.Errorf("%s closed by = %+v, want %q", name, detail.ClosedBy, analyst)
		}
		if detail.Conclusion == nil || *detail.Conclusion != "merged into 1" {
			t.Errorf("%s conclusion = %v, want the stored text", name, detail.Conclusion)
		}
		if detail.AlertCount != 2 {
			t.Errorf("%s alert count = %d, want 2", name, detail.AlertCount)
		}
		wantLinked := []LinkedCase{
			{ID: previous.ID, CaseNumber: previous.CaseNumber, Title: "Previous"},
			{ID: firstChild.ID, CaseNumber: firstChild.CaseNumber, Title: "Child one"},
			{ID: secondChild.ID, CaseNumber: secondChild.CaseNumber, Title: "Child two"},
		}
		if len(detail.LinkedCases) != len(wantLinked) {
			t.Fatalf("%s linked cases = %+v, want %d entries", name, detail.LinkedCases, len(wantLinked))
		}
		for index, want := range wantLinked {
			got := detail.LinkedCases[index]
			if got.ID != want.ID || got.CaseNumber != want.CaseNumber || got.Title != want.Title || got.Status == "" {
				t.Errorf("%s linked case %d = %+v, want %+v", name, index, got, want)
			}
		}
		if detail.MergedInto != nil {
			t.Errorf("%s merged into = %+v, want null", name, detail.MergedInto)
		}
		if detail.LastActivityAt.IsZero() {
			t.Errorf("%s last activity is zero", name)
		}
	}
}

func TestGetDetailNotFound(t *testing.T) {
	service, _ := newTestService(t, 50)

	for _, ref := range []string{
		"00000000-0000-0000-0000-000000000000",
		"abc",
		"99999999999999999999",
	} {
		t.Run(ref, func(t *testing.T) {
			_, err := service.Get(context.Background(), "", ref)
			if !errors.Is(err, ErrCaseNotFound) {
				t.Fatalf("Get(%q) error = %v, want ErrCaseNotFound", ref, err)
			}
		})
	}
}

func TestListAlertsOrderAndCursor(t *testing.T) {
	service, db := newTestService(t, 50)
	detail := insertCase(t, db, caseFixture{Title: "With alerts"})

	third := insertAlertRecord(t, db, alertFixture{
		DetectionID: "det-c", Summary: "Alert three", Severity: alerts.SeverityLow,
		FirstEventAt: testNow.Add(-time.Hour), LastEventAt: testNow.Add(-50 * time.Minute),
	})
	first := insertAlertRecord(t, db, alertFixture{
		DetectionID: "det-a", DetectionVersion: "1.2.3", Summary: "Alert one",
		Severity: alerts.SeverityHigh, FirstEventAt: testNow.Add(-3 * time.Hour),
		LastEventAt: testNow.Add(-2 * time.Hour), EvidenceCount: 4, OccurrenceCount: 7,
	})
	second := insertAlertRecord(t, db, alertFixture{
		DetectionID: "det-b", Summary: "Alert two", Severity: alerts.SeverityMedium,
		FirstEventAt: testNow.Add(-2 * time.Hour), LastEventAt: testNow.Add(-90 * time.Minute),
	})
	linkCaseAlert(t, db, detail.ID, third)
	linkCaseAlert(t, db, detail.ID, first)
	linkCaseAlert(t, db, detail.ID, second)
	if err := db.Exec(
		"UPDATE case_alerts SET outcome = 'MALICIOUS', closure_reason = 'CONFIRMED_THREAT' WHERE case_id = ? AND alert_id = ?",
		detail.ID, second,
	).Error; err != nil {
		t.Fatalf("set alert disposition: %v", err)
	}

	page, err := service.ListAlerts(context.Background(), "", detail.ID, intPointer(2), "")
	if err != nil {
		t.Fatalf("ListAlerts first page: %v", err)
	}
	if len(page.Items) != 2 || page.NextCursor == nil {
		t.Fatalf("first page has %d items and cursor %v, want 2 and one", len(page.Items), page.NextCursor)
	}
	if page.Items[0].ID != first || page.Items[1].ID != second {
		t.Errorf("first page alerts = %s, %s, want %s, %s",
			page.Items[0].ID, page.Items[1].ID, first, second)
	}
	items := page.Items[0]
	if items.Title != "Alert one" || items.Severity != string(alerts.SeverityHigh) ||
		items.Status != "OPEN" || items.DetectionID != "det-a" ||
		items.DetectionVersion != "1.2.3" || items.EvidenceCount != 4 ||
		items.OccurrenceCount != 7 || items.Outcome != nil {
		t.Errorf("alert fields = %+v, want the stored alert", items)
	}
	if !items.FirstEventAt.Equal(testNow.Add(-3 * time.Hour)) {
		t.Errorf("first event = %v, want %v", items.FirstEventAt, testNow.Add(-3*time.Hour))
	}
	if page.Items[1].Outcome == nil || *page.Items[1].Outcome != "MALICIOUS" ||
		page.Items[1].ClosureReason == nil || *page.Items[1].ClosureReason != "CONFIRMED_THREAT" {
		t.Errorf("disposition = %v/%v, want MALICIOUS/CONFIRMED_THREAT",
			page.Items[1].Outcome, page.Items[1].ClosureReason)
	}

	secondPage, err := service.ListAlerts(context.Background(), "", detail.ID, intPointer(2), *page.NextCursor)
	if err != nil {
		t.Fatalf("ListAlerts second page: %v", err)
	}
	if len(secondPage.Items) != 1 || secondPage.Items[0].ID != third {
		t.Errorf("second page = %+v, want only alert %s", secondPage.Items, third)
	}
	if secondPage.NextCursor != nil {
		t.Errorf("second page cursor = %q, want nil", *secondPage.NextCursor)
	}

	if _, err := service.ListAlerts(context.Background(), "", "00000000-0000-0000-0000-000000000000", intPointer(50), ""); !errors.Is(err, ErrCaseNotFound) {
		t.Fatalf("unknown case error = %v, want ErrCaseNotFound", err)
	}
}

func TestTimelineEvidenceOCSF(t *testing.T) {
	service, db := newTestService(t, 50)
	_, alertID, detail := openAlertCase(t, service, db, "brute-force", "Brute force")
	createTestDataset(t, db, "aaa_logs")
	createTestDataset(t, db, "zzz_logs")

	firstEventAt := testNow.Add(-2 * time.Hour)
	firstHash := insertEvidence(t, db, alertID, "evt-1", firstEventAt)
	insertDatasetEvent(t, db, "zzz_logs", firstEventAt, firstHash,
		`{"class_uid":3002,"marker":"zzz"}`)
	insertDatasetEvent(t, db, "aaa_logs", firstEventAt, firstHash,
		`{"class_uid":3002,"marker":"aaa"}`)

	secondEventAt := testNow.Add(-time.Hour)
	insertEvidence(t, db, alertID, "evt-2", secondEventAt)

	entries := timelineAll(t, service, detail.ID, KindEvidence, 50)
	if len(entries) != 2 {
		t.Fatalf("evidence entries = %d, want 2", len(entries))
	}
	if entries[0].Kind != KindEvidence || entries[0].SourceID != "evt-1" ||
		entries[0].AlertID != alertID || !entries[0].At.Equal(firstEventAt) {
		t.Errorf("first evidence = %+v, want evt-1 at %v", entries[0], firstEventAt)
	}
	if !strings.HasPrefix(entries[0].ID, "ev_"+alertID+"_") {
		t.Errorf("evidence id = %q, want the %q prefix", entries[0].ID, "ev_"+alertID+"_")
	}
	var cached map[string]any
	if err := json.Unmarshal(entries[0].OCSF, &cached); err != nil {
		t.Fatalf("decode cached OCSF: %v", err)
	}
	if cached["marker"] != "aaa" {
		t.Errorf("OCSF marker = %v, want aaa from the first dataset", cached["marker"])
	}

	if entries[1].SourceID != "evt-2" || !entries[1].At.Equal(secondEventAt) {
		t.Errorf("second evidence = %+v, want evt-2 at %v", entries[1], secondEventAt)
	}
	if string(entries[1].OCSF) != "null" {
		t.Errorf("expired OCSF = %s, want null", entries[1].OCSF)
	}

	encoded, err := json.Marshal(entries[1])
	if err != nil {
		t.Fatalf("encode evidence entry: %v", err)
	}
	if !strings.Contains(string(encoded), `"ocsf":null`) {
		t.Errorf("evidence JSON = %s, want ocsf null", encoded)
	}
	legacyKey := `"u` + `dm"`
	if strings.Contains(string(encoded), legacyKey) {
		t.Errorf("evidence JSON = %s, want no legacy event key", encoded)
	}
	if strings.Contains(string(encoded), `"actor"`) || strings.Contains(string(encoded), `"action"`) {
		t.Errorf("evidence JSON = %s, want no activity fields", encoded)
	}
}

func TestTimelineRedactsOCSF(t *testing.T) {
	service, db := newTestService(t, 50)
	_, alertID, detail := openAlertCase(t, service, db, "brute-force", "Redaction")
	createTestDataset(t, db, "aaa_logs")
	eventTime := testNow.Add(-time.Hour)
	hash := insertEvidence(t, db, alertID, "evt-secret", eventTime)
	insertDatasetEvent(t, db, "aaa_logs", eventTime, hash,
		`{"class_uid":3002,"unmapped":{"api_key":"s1","private-key":"s2","host":"web01"},`+
			`"actor":{"session":{"uid":"sess-abc"}},"session":{"uid":"sess-abc"}}`)

	entries := timelineAll(t, service, detail.ID, KindEvidence, 50)
	if len(entries) != 1 {
		t.Fatalf("evidence entries = %d, want 1", len(entries))
	}
	var event map[string]any
	if err := json.Unmarshal(entries[0].OCSF, &event); err != nil {
		t.Fatalf("decode redacted OCSF: %v", err)
	}
	unmapped, ok := event["unmapped"].(map[string]any)
	if !ok {
		t.Fatalf("OCSF unmapped = %T, want an object", event["unmapped"])
	}
	if unmapped["api_key"] != "[REDACTED]" || unmapped["private-key"] != "[REDACTED]" {
		t.Errorf("OCSF unmapped = %v, want both secrets redacted", unmapped)
	}
	if unmapped["host"] != "web01" {
		t.Errorf("OCSF unmapped.host = %v, want web01", unmapped["host"])
	}
	encoded, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("encode evidence page: %v", err)
	}
	for _, secret := range []string{"s1", "s2", "sess-abc"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("evidence page contains the secret %q: %s", secret, encoded)
		}
	}
}

func TestTimelineNonObjectOCSFIsNull(t *testing.T) {
	service, db := newTestService(t, 50)
	_, alertID, detail := openAlertCase(t, service, db, "brute-force", "Non-object")
	createTestDataset(t, db, "aaa_logs")
	eventTime := testNow.Add(-time.Hour)
	hash := insertEvidence(t, db, alertID, "evt-array", eventTime)
	insertDatasetEvent(t, db, "aaa_logs", eventTime, hash, `[1,2]`)

	entries := timelineAll(t, service, detail.ID, KindEvidence, 50)
	if len(entries) != 1 {
		t.Fatalf("evidence entries = %d, want 1", len(entries))
	}
	if string(entries[0].OCSF) != "null" {
		t.Errorf("non-object OCSF = %s, want null", entries[0].OCSF)
	}
}

func TestTimelineActivityOnly(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	detail := insertCase(t, db, caseFixture{Title: "Activity"})
	alertID := insertAlertRecord(t, db, alertFixture{DetectionID: "det-1", Summary: "Alert"})

	insertCaseAudit(t, db, detail.ID, eventCaseCreated, "SYSTEM", nil, testNow.Add(-3*time.Hour), nil)
	insertCaseAudit(t, db, detail.ID, eventCaseAlertAdded, "SYSTEM", nil, testNow.Add(-2*time.Hour),
		map[string]any{"alertId": alertID})
	insertCaseAudit(t, db, detail.ID, eventCaseAssigned, "USER", &analyst, testNow.Add(-time.Hour),
		map[string]any{"assigneeId": analyst})

	entries := timelineAll(t, service, detail.ID, KindActivity, 50)
	if len(entries) != 3 {
		t.Fatalf("activity entries = %d, want 3", len(entries))
	}
	wantActions := []string{"CASE_CREATED", "ALERT_ADDED", "ASSIGNED"}
	for index, want := range wantActions {
		if entries[index].Action != want || entries[index].Kind != KindActivity {
			t.Errorf("entry %d = %s/%s, want ACTIVITY/%s", index, entries[index].Kind, entries[index].Action, want)
		}
	}
	if string(entries[0].Actor) != "null" || string(entries[1].Actor) != "null" {
		t.Errorf("system actors = %s and %s, want null", entries[0].Actor, entries[1].Actor)
	}
	var actor CaseAssignee
	if err := json.Unmarshal(entries[2].Actor, &actor); err != nil {
		t.Fatalf("decode assigned actor: %v", err)
	}
	if actor.ID != analyst || actor.DisplayName != "analyst@example.com" {
		t.Errorf("assigned actor = %+v, want the analyst", actor)
	}
	if string(entries[0].Details) != "{}" {
		t.Errorf("CASE_CREATED details = %s, want {}", entries[0].Details)
	}
	added := entryDetails(t, entries[1])
	if added["alertId"] != alertID {
		t.Errorf("ALERT_ADDED details = %v, want alertId %q", added, alertID)
	}
	assigned := entryDetails(t, entries[2])
	assignee, ok := assigned["assignee"].(map[string]any)
	if !ok || assignee["id"] != analyst || assignee["displayName"] != "analyst@example.com" {
		t.Errorf("ASSIGNED details = %v, want the assignee", assigned)
	}

	encoded, err := json.Marshal(entries[0])
	if err != nil {
		t.Fatalf("encode activity entry: %v", err)
	}
	if !strings.Contains(string(encoded), `"actor":null`) {
		t.Errorf("system activity JSON = %s, want actor null", encoded)
	}
	if !strings.Contains(string(encoded), `"details":{}`) {
		t.Errorf("system activity JSON = %s, want empty details", encoded)
	}
	if strings.Contains(string(encoded), `"ocsf"`) || strings.Contains(string(encoded), `"sourceId"`) {
		t.Errorf("activity JSON = %s, want no evidence fields", encoded)
	}
}

func TestTimelineActivityDetailsFromAllowlist(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	detail := insertCase(t, db, caseFixture{Title: "Allowlist"})

	insertCaseAudit(t, db, detail.ID, eventCaseAssigned, "USER", &analyst, testNow.Add(-2*time.Hour),
		map[string]any{"assigneeId": analyst, "secret": "x"})
	insertCaseAudit(t, db, detail.ID, "simple_siem.case.unknown", "SYSTEM", nil, testNow.Add(-90*time.Minute),
		map[string]any{"other": "value"})
	insertCaseAudit(t, db, detail.ID, eventCaseStatusChanged, "USER", &analyst, testNow.Add(-time.Hour),
		map[string]any{"from": StatusOpen, "to": StatusInProgress, "extra": "x"})

	entries := timelineAll(t, service, detail.ID, "", 50)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want the unknown audit event skipped", len(entries))
	}
	assigned := entryDetails(t, entries[0])
	if entries[0].Action != "ASSIGNED" || len(assigned) != 1 {
		t.Fatalf("ASSIGNED entry = %+v, want only the assignee detail", entries[0])
	}
	if _, leaked := assigned["secret"]; leaked {
		t.Errorf("ASSIGNED details leaked a field: %v", assigned)
	}
	changed := entryDetails(t, entries[1])
	if entries[1].Action != "STATUS_CHANGED" || len(changed) != 2 ||
		changed["from"] != StatusOpen || changed["to"] != StatusInProgress {
		t.Errorf("STATUS_CHANGED details = %v, want only from and to", changed)
	}
}

func TestTimelineRecurrenceLinked(t *testing.T) {
	service, db := newTestService(t, 50)
	closedCase, closedAlert := closedCaseWithAlert(t, db, caseFixture{Title: "Closed"})
	_, _, recurrence := runRecurrence(t, service, db, closedAlert, "brute-force", "Recurrence")

	entries := timelineAll(t, service, recurrence.ID, KindActivity, 50)
	var linked TimelineEntry
	found := false
	for _, entry := range entries {
		if entry.Action == "RECURRENCE_LINKED" {
			linked, found = entry, true
			break
		}
	}
	if !found {
		t.Fatalf("no RECURRENCE_LINKED entry in %+v", entries)
	}
	if string(linked.Actor) != "null" {
		t.Errorf("RECURRENCE_LINKED actor = %s, want null", linked.Actor)
	}
	want := map[string]any{
		"caseId":     closedCase.ID,
		"caseNumber": float64(closedCase.CaseNumber),
	}
	if details := entryDetails(t, linked); !reflect.DeepEqual(details, want) {
		t.Errorf("RECURRENCE_LINKED details = %v, want %v", details, want)
	}
}

func TestTimelineClosedAction(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	closedAt := testNow
	detail := insertCase(t, db, caseFixture{
		Title: "Closed", Status: StatusClosed, Outcome: stringPointer(OutcomeAccepted),
		ClosureReason: stringPointer(ClosureReasonOther), ClosedAt: &closedAt, ClosedBy: &analyst,
	})
	insertCaseAudit(t, db, detail.ID, "simple_siem.case.closed", "USER", &analyst, testNow,
		map[string]any{
			"from": StatusInProgress, "to": StatusClosed, "outcome": OutcomeAccepted,
			"closureReason": ClosureReasonOther, "alertCount": 1, "extra": "x",
		})

	entries := timelineAll(t, service, detail.ID, KindActivity, 50)
	if len(entries) != 1 {
		t.Fatalf("activity entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Action != "CLOSED" {
		t.Errorf("action = %q, want CLOSED", entry.Action)
	}
	var actor CaseAssignee
	if err := json.Unmarshal(entry.Actor, &actor); err != nil {
		t.Fatalf("decode CLOSED actor: %v", err)
	}
	if actor.ID != analyst {
		t.Errorf("CLOSED actor = %+v, want %q", actor, analyst)
	}
	want := map[string]any{"outcome": OutcomeAccepted, "closureReason": ClosureReasonOther}
	if details := entryDetails(t, entry); !reflect.DeepEqual(details, want) {
		t.Errorf("CLOSED details = %v, want %v", details, want)
	}
}

func TestTimelineMixedKindsPaginate(t *testing.T) {
	service, db := newTestService(t, 50)
	detail := insertCase(t, db, caseFixture{Title: "Mixed"})
	alertID := insertAlertRecord(t, db, alertFixture{DetectionID: "det-1", Summary: "Alert"})
	linkCaseAlert(t, db, detail.ID, alertID)
	insertEvidence(t, db, alertID, "evt-1", testNow.Add(-4*time.Hour))
	insertEvidence(t, db, alertID, "evt-2", testNow.Add(-2*time.Hour))
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	insertCaseAudit(t, db, detail.ID, eventCaseAssigned, "USER", &analyst, testNow.Add(-3*time.Hour),
		map[string]any{"assigneeId": analyst})
	insertCaseAudit(t, db, detail.ID, eventCaseStatusChanged, "USER", &analyst, testNow.Add(-time.Hour),
		map[string]any{"from": StatusOpen, "to": StatusInProgress})

	entries := timelineAll(t, service, detail.ID, "", 1)
	if len(entries) != 4 {
		t.Fatalf("mixed entries = %d, want 4", len(entries))
	}
	wantKinds := []string{KindEvidence, KindActivity, KindEvidence, KindActivity}
	wantTimes := []time.Time{
		testNow.Add(-4 * time.Hour), testNow.Add(-3 * time.Hour),
		testNow.Add(-2 * time.Hour), testNow.Add(-time.Hour),
	}
	seen := map[string]bool{}
	for index, entry := range entries {
		if entry.Kind != wantKinds[index] || !entry.At.Equal(wantTimes[index]) {
			t.Errorf("entry %d = %s at %v, want %s at %v",
				index, entry.Kind, entry.At, wantKinds[index], wantTimes[index])
		}
		if seen[entry.ID] {
			t.Errorf("entry %q repeated", entry.ID)
		}
		seen[entry.ID] = true
	}
}

func TestTimelineRejectsInvalidKind(t *testing.T) {
	service, db := newTestService(t, 50)
	detail := insertCase(t, db, caseFixture{Title: "Kind"})

	_, err := service.Timeline(context.Background(), "", detail.ID, "NOTE", intPointer(50), "")
	expectValidationError(t, err, "kind")
	if _, err := service.Timeline(context.Background(), "", "00000000-0000-0000-0000-000000000000", "", intPointer(50), ""); !errors.Is(err, ErrCaseNotFound) {
		t.Fatalf("unknown case error = %v, want ErrCaseNotFound", err)
	}
}

func encodeCursorPayload(t *testing.T, payload testCursorPayload) string {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal cursor: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(encoded)
}
func TestAssignMovesOpenCaseToInProgress(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{Title: "Assign me"})
	actor := Actor{
		UserID: analyst, SessionID: testSessionID, RequestID: "request-1",
		IP: net.ParseIP("192.0.2.10"),
	}

	updated, err := service.Assign(context.Background(), actor, stored.ID, &analyst, stored.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}
	if updated.Status != StatusInProgress {
		t.Errorf("status = %q, want %q", updated.Status, StatusInProgress)
	}
	if updated.Assignee == nil || updated.Assignee.ID != analyst {
		t.Errorf("assignee = %+v, want %q", updated.Assignee, analyst)
	}
	if updated.Version != stored.Version+1 {
		t.Errorf("version = %d, want %d", updated.Version, stored.Version+1)
	}

	audits, _, err := audit.List(context.Background(), db,
		audit.Filter{TargetType: "CASE", TargetID: stored.ID}, 1, 100)
	if err != nil {
		t.Fatalf("read audit events: %v", err)
	}
	assigned, ok := findAuditEvent(audits, eventCaseAssigned)
	if !ok {
		t.Fatalf("no %s audit event", eventCaseAssigned)
	}
	if assigned.ActorType != "USER" || assigned.ActorID == nil || *assigned.ActorID != analyst {
		t.Errorf("assigned actor = %s/%v, want USER/%q", assigned.ActorType, assigned.ActorID, analyst)
	}
	if assigned.ActorSessionID == nil || *assigned.ActorSessionID != testSessionID {
		t.Errorf("assigned session = %v, want the session id", assigned.ActorSessionID)
	}
	if assigned.RequestID != "request-1" {
		t.Errorf("assigned request id = %q, want request-1", assigned.RequestID)
	}
	if assigned.SourceIP == nil || assigned.SourceIP.String() != "192.0.2.10" {
		t.Errorf("assigned source ip = %v, want 192.0.2.10", assigned.SourceIP)
	}
	if !reflect.DeepEqual(assigned.Changes, map[string]any{"assigneeId": analyst}) {
		t.Errorf("assigned changes = %v, want the assignee", assigned.Changes)
	}
	statusChanged, ok := findAuditEvent(audits, eventCaseStatusChanged)
	if !ok {
		t.Fatalf("no %s audit event", eventCaseStatusChanged)
	}
	if !reflect.DeepEqual(statusChanged.Changes, map[string]any{"from": StatusOpen, "to": StatusInProgress}) {
		t.Errorf("status changes = %v, want OPEN to IN_PROGRESS", statusChanged.Changes)
	}

	entries := timelineAll(t, service, stored.ID, KindActivity, 50)
	if len(entries) != 2 {
		t.Fatalf("timeline has %d activity entries, want 2", len(entries))
	}
	actions := make([]string, 0, len(entries))
	for index, entry := range entries {
		var timelineActor CaseAssignee
		if err := json.Unmarshal(entry.Actor, &timelineActor); err != nil {
			t.Fatalf("decode entry %d actor: %v", index, err)
		}
		if timelineActor.ID != analyst {
			t.Errorf("entry %d actor = %+v, want the analyst", index, timelineActor)
		}
		actions = append(actions, entry.Action)
	}
	slices.Sort(actions)
	if !slices.Equal(actions, []string{"ASSIGNED", "STATUS_CHANGED"}) {
		t.Errorf("timeline actions = %v, want ASSIGNED and STATUS_CHANGED", actions)
	}

	assignedEvents := outboxEventsOfType(t, db, outbox.TypeCaseAssigned)
	if len(assignedEvents) != 1 {
		t.Fatalf("outbox has %d case.assigned rows, want 1", len(assignedEvents))
	}
	wantAssigned := map[string]any{
		"caseId":     stored.ID,
		"caseNumber": float64(stored.CaseNumber),
		"assigneeId": analyst,
		"onCall":     false,
		"link":       testPublicURL + "/cases/" + strconv.FormatInt(stored.CaseNumber, 10),
	}
	if payload := decodeObject(t, assignedEvents[0].Payload); !reflect.DeepEqual(payload, wantAssigned) {
		t.Errorf("case.assigned payload = %v, want %v", payload, wantAssigned)
	}
	var eventActor outbox.Actor
	if err := json.Unmarshal(assignedEvents[0].Actor, &eventActor); err != nil {
		t.Fatalf("decode case.assigned actor: %v", err)
	}
	if eventActor != (outbox.Actor{Type: outbox.ActorUser, ID: analyst}) {
		t.Errorf("case.assigned actor = %+v, want the analyst", eventActor)
	}

	statusEvents := outboxEventsOfType(t, db, outbox.TypeCaseStatusChanged)
	if len(statusEvents) != 1 {
		t.Fatalf("outbox has %d case.status_changed rows, want 1", len(statusEvents))
	}
	wantStatus := map[string]any{
		"caseId":     stored.ID,
		"caseNumber": float64(stored.CaseNumber),
		"from":       StatusOpen,
		"to":         StatusInProgress,
		"link":       testPublicURL + "/cases/" + strconv.FormatInt(stored.CaseNumber, 10),
	}
	if payload := decodeObject(t, statusEvents[0].Payload); !reflect.DeepEqual(payload, wantStatus) {
		t.Errorf("case.status_changed payload = %v, want %v", payload, wantStatus)
	}
}

func TestUnassignKeepsInProgress(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{
		Title: "Unassign me", Status: StatusInProgress, AssigneeID: &analyst,
	})

	updated, err := service.Assign(context.Background(), testActor(analyst), stored.ID, nil, stored.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}
	if updated.Status != StatusInProgress {
		t.Errorf("status = %q, want it to stay %q", updated.Status, StatusInProgress)
	}
	if updated.Assignee != nil {
		t.Errorf("assignee = %+v, want none", updated.Assignee)
	}
	if updated.Version != stored.Version+1 {
		t.Errorf("version = %d, want %d", updated.Version, stored.Version+1)
	}

	events := outboxEventsOfType(t, db, outbox.TypeCaseAssigned)
	if len(events) != 1 {
		t.Fatalf("outbox has %d case.assigned rows, want 1", len(events))
	}
	payload := decodeObject(t, events[0].Payload)
	if payload["assigneeId"] != nil {
		t.Errorf("case.assigned assigneeId = %v, want null", payload["assigneeId"])
	}
	if payload["onCall"] != false {
		t.Errorf("case.assigned onCall = %v, want false", payload["onCall"])
	}
	if count := len(outboxEventsOfType(t, db, outbox.TypeCaseStatusChanged)); count != 0 {
		t.Errorf("outbox has %d case.status_changed rows, want 0", count)
	}

	audits, _, err := audit.List(context.Background(), db,
		audit.Filter{TargetType: "CASE", TargetID: stored.ID}, 1, 100)
	if err != nil {
		t.Fatalf("read audit events: %v", err)
	}
	unassigned, ok := findAuditEvent(audits, eventCaseUnassigned)
	if !ok {
		t.Fatalf("no %s audit event", eventCaseUnassigned)
	}
	if len(unassigned.Changes) != 0 {
		t.Errorf("unassigned changes = %v, want {}", unassigned.Changes)
	}
	if len(audits) != 1 {
		t.Errorf("audit has %d events, want only the unassign", len(audits))
	}
}

func TestAssignRejectsStaleVersion(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{Title: "Stale"})
	if err := db.Exec("UPDATE cases SET version = 3 WHERE id = ?", stored.ID).Error; err != nil {
		t.Fatalf("bump version: %v", err)
	}

	_, err := service.Assign(context.Background(), testActor(analyst), stored.ID, &analyst, 1)
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("error = %v, want ErrVersionConflict", err)
	}
	after := loadCaseByID(t, db, stored.ID)
	if after.AssigneeUserID != nil || after.Version != 3 {
		t.Errorf("case changed to assignee %v version %d, want none and 3", after.AssigneeUserID, after.Version)
	}
	expectNoAssignWrites(t, db, stored.ID)
}

func TestAssignRejectsClosedCase(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	closed := testNow.Add(-time.Hour)
	stored := insertCase(t, db, caseFixture{
		Title: "Closed", Status: StatusClosed, ClosedAt: &closed,
	})

	for _, version := range []int{stored.Version, stored.Version + 5} {
		_, err := service.Assign(context.Background(), testActor(analyst), stored.ID, &analyst, version)
		if !errors.Is(err, ErrCaseClosed) {
			t.Fatalf("Assign version %d error = %v, want ErrCaseClosed", version, err)
		}
	}
	after := loadCaseByID(t, db, stored.ID)
	if after.AssigneeUserID != nil || after.Version != stored.Version {
		t.Errorf("closed case changed to assignee %v version %d", after.AssigneeUserID, after.Version)
	}
	expectNoAssignWrites(t, db, stored.ID)
}

func TestAssignRejectsInvalidAssignee(t *testing.T) {
	disabled := func(t *testing.T, db *gorm.DB) *string {
		userID := createUser(t, db, "disabled@example.com", "ANALYST")
		if err := db.Exec("UPDATE users SET status = 'DISABLED' WHERE id = ?", userID).Error; err != nil {
			t.Fatalf("disable user: %v", err)
		}
		return &userID
	}
	withoutRead := func(t *testing.T, db *gorm.DB) *string {
		userID := createUser(t, db, "service@example.com", "SERVICE")
		return &userID
	}
	unknown := func(t *testing.T, db *gorm.DB) *string {
		userID := "00000000-0000-0000-0000-000000000001"
		return &userID
	}
	tests := []struct {
		name     string
		assignee func(*testing.T, *gorm.DB) *string
	}{
		{"disabled", disabled},
		{"without case:read", withoutRead},
		{"unknown", unknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, db := newTestService(t, 50)
			actorID := createUser(t, db, "actor@example.com", "ANALYST")
			stored := insertCase(t, db, caseFixture{Title: "Invalid assignee"})

			_, err := service.Assign(context.Background(), testActor(actorID), stored.ID, test.assignee(t, db), stored.Version)
			if !errors.Is(err, ErrInvalidAssignee) {
				t.Fatalf("error = %v, want ErrInvalidAssignee", err)
			}
			expectValidationError(t, err, "assigneeId")

			after := loadCaseByID(t, db, stored.ID)
			if after.AssigneeUserID != nil || after.Version != stored.Version {
				t.Errorf("case changed to assignee %v version %d, want none and %d",
					after.AssigneeUserID, after.Version, stored.Version)
			}
			expectNoAssignWrites(t, db, stored.ID)
		})
	}
}

func TestAssignSameAssigneeStartsWorkOnOpenCase(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{Title: "Start work", AssigneeID: &analyst})

	updated, err := service.Assign(context.Background(), testActor(analyst), stored.ID, &analyst, stored.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}
	if updated.Status != StatusInProgress {
		t.Errorf("status = %q, want %q", updated.Status, StatusInProgress)
	}
	if updated.Version != stored.Version+1 {
		t.Errorf("version = %d, want %d", updated.Version, stored.Version+1)
	}
	if updated.Assignee == nil || updated.Assignee.ID != analyst {
		t.Errorf("assignee = %+v, want the same analyst", updated.Assignee)
	}

	audits, _, err := audit.List(context.Background(), db,
		audit.Filter{TargetType: "CASE", TargetID: stored.ID}, 1, 100)
	if err != nil {
		t.Fatalf("read audit events: %v", err)
	}
	if len(audits) != 1 {
		t.Fatalf("audit has %d events, want only the status change", len(audits))
	}
	statusChanged, ok := findAuditEvent(audits, eventCaseStatusChanged)
	if !ok {
		t.Fatalf("no %s audit event", eventCaseStatusChanged)
	}
	wantChanges := map[string]any{"from": StatusOpen, "to": StatusInProgress}
	if !reflect.DeepEqual(statusChanged.Changes, wantChanges) {
		t.Errorf("status changes = %v, want %v", statusChanged.Changes, wantChanges)
	}
	if _, ok := findAuditEvent(audits, eventCaseAssigned); ok {
		t.Errorf("audit has a %s event, want none", eventCaseAssigned)
	}

	statusEvents := outboxEventsOfType(t, db, outbox.TypeCaseStatusChanged)
	if len(statusEvents) != 1 {
		t.Fatalf("outbox has %d case.status_changed rows, want 1", len(statusEvents))
	}
	wantPayload := map[string]any{
		"caseId":     stored.ID,
		"caseNumber": float64(stored.CaseNumber),
		"from":       StatusOpen,
		"to":         StatusInProgress,
		"link":       testPublicURL + "/cases/" + strconv.FormatInt(stored.CaseNumber, 10),
	}
	if payload := decodeObject(t, statusEvents[0].Payload); !reflect.DeepEqual(payload, wantPayload) {
		t.Errorf("case.status_changed payload = %v, want %v", payload, wantPayload)
	}
	if assignedEvents := outboxEventsOfType(t, db, outbox.TypeCaseAssigned); len(assignedEvents) != 0 {
		t.Errorf("outbox has %d case.assigned rows, want 0", len(assignedEvents))
	}
}

func TestAssignSameAssigneeInProgressIsNoOp(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{
		Title: "Same", Status: StatusInProgress, AssigneeID: &analyst,
	})

	updated, err := service.Assign(context.Background(), testActor(analyst), stored.ID, &analyst, stored.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}
	if updated.Version != stored.Version || updated.Status != StatusInProgress {
		t.Errorf("detail version/status = %d/%q, want %d/%q",
			updated.Version, updated.Status, stored.Version, StatusInProgress)
	}
	if updated.Assignee == nil || updated.Assignee.ID != analyst {
		t.Errorf("assignee = %+v, want the same analyst", updated.Assignee)
	}
	expectNoAssignWrites(t, db, stored.ID)
}

func TestAssignUppercaseSameAssigneeIsNoOp(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{
		Title: "Same upper", Status: StatusInProgress, AssigneeID: &analyst,
	})
	upperAssignee := strings.ToUpper(analyst)

	updated, err := service.Assign(
		context.Background(), testActor(analyst), strings.ToUpper(stored.ID), &upperAssignee, stored.Version,
	)
	if err != nil {
		t.Fatalf("Assign with upper-case ids: %v", err)
	}
	if updated.Version != stored.Version || updated.Status != StatusInProgress {
		t.Errorf("detail version/status = %d/%q, want %d/%q",
			updated.Version, updated.Status, stored.Version, StatusInProgress)
	}
	if updated.Assignee == nil || updated.Assignee.ID != analyst {
		t.Errorf("assignee = %+v, want the same analyst", updated.Assignee)
	}
	expectNoAssignWrites(t, db, stored.ID)
}

func TestUnassignUnassignedCaseIsNoOp(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{Title: "Unassigned"})

	updated, err := service.Assign(context.Background(), testActor(analyst), stored.ID, nil, stored.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}
	if updated.Version != stored.Version || updated.Status != StatusOpen {
		t.Errorf("detail version/status = %d/%q, want %d/%q",
			updated.Version, updated.Status, stored.Version, StatusOpen)
	}
	if updated.Assignee != nil {
		t.Errorf("assignee = %+v, want none", updated.Assignee)
	}
	expectNoAssignWrites(t, db, stored.ID)
}

func testActor(userID string) Actor {
	return Actor{UserID: userID, SessionID: testSessionID, RequestID: "request-1"}
}

func loadCaseByID(t *testing.T, db *gorm.DB, caseID string) caseRow {
	t.Helper()
	var stored caseRow
	err := db.Raw(`
		SELECT id::text AS id, case_number, title, status, severity, detection_id,
		       assignee_user_id::text AS assignee_user_id, first_event_at, last_event_at, version
		FROM cases WHERE id = ?`, caseID).Scan(&stored).Error
	if err != nil {
		t.Fatalf("load case %q: %v", caseID, err)
	}
	return stored
}

// expectNoAssignWrites checks that an assign attempt wrote no audit or outbox
// rows and left the case unchanged.
func expectNoAssignWrites(t *testing.T, db *gorm.DB, caseID string) {
	t.Helper()
	if count := countRows(t, db, "audit_events WHERE target_type = 'CASE' AND target_id = ?", caseID); count != 0 {
		t.Errorf("audit has %d case events, want 0", count)
	}
	if count := countRows(t, db, "event_outbox"); count != 0 {
		t.Errorf("outbox has %d rows, want 0", count)
	}
}

func TestCountsCapped(t *testing.T) {
	service, db := newTestService(t, 50)
	actor := createUser(t, db, "actor@example.com", "ANALYST")
	insertBulkCases(t, db, 1200, StatusClosed, testNow.Add(-2*time.Hour))

	counts, err := service.Counts(context.Background(), actor, ListFilter{
		From: timePointer(testNow.Add(-24 * time.Hour)), To: timePointer(testNow),
	}, "")
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts.Status.Closed != CountsCap || counts.Status.All != CountsCap {
		t.Errorf("CLOSED/ALL = %d/%d, want %d/%d", counts.Status.Closed, counts.Status.All, CountsCap, CountsCap)
	}
	if counts.Scope.All != CountsCap {
		t.Errorf("scope all = %d, want %d", counts.Scope.All, CountsCap)
	}
	if counts.Cap != CountsCap {
		t.Errorf("cap = %d, want %d", counts.Cap, CountsCap)
	}
	if counts.Status.Open != 0 || counts.Status.InProgress != 0 {
		t.Errorf("OPEN/IN_PROGRESS = %d/%d, want 0/0", counts.Status.Open, counts.Status.InProgress)
	}
}

func TestCountsOpenIgnoresTimeRange(t *testing.T) {
	service, db := newTestService(t, 50)
	actor := createUser(t, db, "actor@example.com", "ANALYST")
	oldEvent := testNow.Add(-30 * 24 * time.Hour)
	insertCase(t, db, caseFixture{
		Title: "Old open", Status: StatusOpen,
		FirstEventAt: oldEvent, LastEventAt: oldEvent, CreatedAt: oldEvent,
	})
	insertCase(t, db, caseFixture{
		Title: "Closed inside", Status: StatusClosed, ClosedAt: timePointer(testNow.Add(-2 * time.Hour)),
		LastEventAt: testNow.Add(-2 * time.Hour),
	})
	insertCase(t, db, caseFixture{
		Title: "Closed outside", Status: StatusClosed, ClosedAt: timePointer(oldEvent),
		LastEventAt: oldEvent, CreatedAt: oldEvent,
	})

	filter := ListFilter{
		From: timePointer(testNow.Add(-24 * time.Hour)), To: timePointer(testNow),
		TimeField: TimeFieldLastEventAt,
	}
	counts, err := service.Counts(context.Background(), actor, filter, "")
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if counts.Status.Open != 1 {
		t.Errorf("OPEN = %d, want the 30-day-old open case", counts.Status.Open)
	}
	if counts.Status.Closed != 1 {
		t.Errorf("CLOSED = %d, want only the case inside the range", counts.Status.Closed)
	}
	if counts.Status.All != 1 {
		t.Errorf("ALL = %d, want only the cases inside the range", counts.Status.All)
	}

	openScopes, err := service.Counts(context.Background(), actor, filter, StatusOpen)
	if err != nil {
		t.Fatalf("Counts tab open: %v", err)
	}
	if openScopes.Scope.All != 1 || openScopes.Scope.Unassigned != 1 {
		t.Errorf("open scopes = %+v, want the old open case counted", openScopes.Scope)
	}
	closedScopes, err := service.Counts(context.Background(), actor, filter, StatusClosed)
	if err != nil {
		t.Fatalf("Counts tab closed: %v", err)
	}
	if closedScopes.Scope.All != 1 {
		t.Errorf("closed scope all = %d, want only the case inside the range", closedScopes.Scope.All)
	}
}

func TestCountsScopeFollowsTab(t *testing.T) {
	service, db := newTestService(t, 50)
	alice := createUser(t, db, "alice@example.com", "ANALYST")
	insertCase(t, db, caseFixture{Title: "Open unassigned"})
	insertCase(t, db, caseFixture{Title: "Open mine", AssigneeID: &alice})
	insertCase(t, db, caseFixture{Title: "In progress mine", Status: StatusInProgress, AssigneeID: &alice})
	insertCase(t, db, caseFixture{Title: "Closed unassigned", Status: StatusClosed})
	filter := ListFilter{Scope: ScopeMine}

	tests := []struct {
		name   string
		status string
		want   ScopeCounts
	}{
		{"open", StatusOpen, ScopeCounts{Mine: 1, Unassigned: 1, All: 2}},
		{"in progress", StatusInProgress, ScopeCounts{Mine: 1, Unassigned: 0, All: 1}},
		{"closed", StatusClosed, ScopeCounts{Mine: 0, Unassigned: 1, All: 1}},
		{"all", "", ScopeCounts{Mine: 2, Unassigned: 2, All: 4}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			counts, err := service.Counts(context.Background(), alice, filter, test.status)
			if err != nil {
				t.Fatalf("Counts: %v", err)
			}
			if counts.Scope != test.want {
				t.Errorf("scope = %+v, want %+v", counts.Scope, test.want)
			}
		})
	}

	_, err := service.Counts(context.Background(), alice, filter, "bogus")
	expectValidationError(t, err, "status")
}

func TestCountsAfterConcurrentCommit(t *testing.T) {
	writer, db := newTestService(t, 50)
	reader := NewService(db, testPublicURL, 50)
	actor := createUser(t, db, "actor@example.com", "ANALYST")
	alertID := insertAlert(t, db, "brute-force", "Brute force", alerts.SeverityHigh)

	tx := db.Begin()
	if tx.Error != nil {
		t.Fatalf("begin alert transaction: %v", tx.Error)
	}
	committed := false
	t.Cleanup(func() {
		if !committed {
			tx.Rollback()
		}
	})
	if _, err := writer.AlertCreated(context.Background(), tx, newAlert(alertID, "brute-force", "Brute force")); err != nil {
		t.Fatalf("AlertCreated in the pending transaction: %v", err)
	}

	before, err := reader.Counts(context.Background(), actor, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts while the creation is pending: %v", err)
	}
	if before.Status.Open != 0 || before.Scope.All != 0 {
		t.Fatalf("pending counts = %+v, want the uncommitted case invisible", before)
	}

	if err := tx.Commit().Error; err != nil {
		t.Fatalf("commit alert transaction: %v", err)
	}
	committed = true

	after, err := reader.Counts(context.Background(), actor, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts after commit: %v", err)
	}
	if after.Status.Open != 1 || after.Status.All != 1 || after.Scope.All != 1 {
		t.Errorf("after commit counts = %+v, want 1 open / 1 all", after)
	}
}

func TestCountsAfterEvidenceAdded(t *testing.T) {
	service, db := newTestService(t, 50)
	actor := createUser(t, db, "actor@example.com", "ANALYST")
	oldEvent := testNow.Add(-30 * 24 * time.Hour)
	oldCase := insertCase(t, db, caseFixture{Title: "Old evidence", LastEventAt: oldEvent})
	alertID := insertAlertRecord(t, db, alertFixture{
		DetectionID: "brute-force", Summary: "Old evidence",
		FirstEventAt: oldEvent, LastEventAt: oldEvent,
	})
	linkCaseAlert(t, db, oldCase.ID, alertID)
	filter := ListFilter{
		From: timePointer(testNow.Add(-24 * time.Hour)), To: timePointer(testNow),
		TimeField: TimeFieldLastEventAt,
	}

	before, err := service.Counts(context.Background(), actor, filter, "")
	if err != nil {
		t.Fatalf("Counts before evidence: %v", err)
	}
	if before.Status.All != 0 || before.Scope.All != 0 {
		t.Fatalf("before evidence counts = %+v, want the old case outside the range", before)
	}

	runEvidenceAdded(t, service, db, alertID, testNow.Add(-time.Hour), 1)

	after, err := service.Counts(context.Background(), actor, filter, "")
	if err != nil {
		t.Fatalf("Counts after evidence: %v", err)
	}
	page, err := service.List(context.Background(), actor, filter)
	if err != nil {
		t.Fatalf("List after evidence: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].ID != oldCase.ID {
		t.Fatalf("filtered list = %+v, want only the moved case %q", page.Items, oldCase.ID)
	}
	if after.Status.All != int64(len(page.Items)) || after.Scope.All != int64(len(page.Items)) {
		t.Errorf("after evidence counts = %+v, want the %d listed case counted", after, len(page.Items))
	}
}

func TestCountsAfterRolledBackCreation(t *testing.T) {
	writer, db := newTestService(t, 50)
	reader := NewService(db, testPublicURL, 50)
	actor := createUser(t, db, "actor@example.com", "ANALYST")
	alertID := insertAlert(t, db, "brute-force", "Brute force", alerts.SeverityHigh)
	rollback := errors.New("roll back the case creation")

	err := db.Transaction(func(tx *gorm.DB) error {
		if _, err := writer.AlertCreated(context.Background(), tx, newAlert(alertID, "brute-force", "Brute force")); err != nil {
			return err
		}
		if _, err := reader.Counts(context.Background(), actor, ListFilter{}, ""); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("transaction error = %v, want %v", err, rollback)
	}

	replicas := []struct {
		name    string
		service *Service
	}{
		{"writer", writer},
		{"reader", reader},
	}
	for _, replica := range replicas {
		counts, err := replica.service.Counts(context.Background(), actor, ListFilter{}, "")
		if err != nil {
			t.Fatalf("%s Counts after rollback: %v", replica.name, err)
		}
		if counts.Status.Open != 0 || counts.Status.All != 0 || counts.Scope.All != 0 {
			t.Errorf("%s counts after rollback = %+v, want the rolled-back case invisible", replica.name, counts)
		}
	}
}

func TestCountsArePerUser(t *testing.T) {
	service, db := newTestService(t, 50)
	alice := createUser(t, db, "alice@example.com", "ANALYST")
	bob := createUser(t, db, "bob@example.com", "ANALYST")
	insertCase(t, db, caseFixture{Title: "Alice one", AssigneeID: &alice})
	insertCase(t, db, caseFixture{Title: "Alice two", AssigneeID: &alice})
	insertCase(t, db, caseFixture{Title: "Bob one", AssigneeID: &bob})

	filter := ListFilter{Scope: ScopeMine}
	aliceCounts, err := service.Counts(context.Background(), alice, filter, "")
	if err != nil {
		t.Fatalf("Counts for alice: %v", err)
	}
	bobCounts, err := service.Counts(context.Background(), bob, filter, "")
	if err != nil {
		t.Fatalf("Counts for bob: %v", err)
	}
	if aliceCounts.Scope.Mine != 2 {
		t.Errorf("alice mine = %d, want 2", aliceCounts.Scope.Mine)
	}
	if bobCounts.Scope.Mine != 1 {
		t.Errorf("bob mine = %d, want 1", bobCounts.Scope.Mine)
	}
}

func TestCountsReflectDirectCommit(t *testing.T) {
	service, db := newTestService(t, 50)
	actor := createUser(t, db, "actor@example.com", "ANALYST")
	insertCase(t, db, caseFixture{Title: "First"})

	first, err := service.Counts(context.Background(), actor, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if first.Scope.All != 1 {
		t.Fatalf("all = %d, want 1", first.Scope.All)
	}

	insertCase(t, db, caseFixture{Title: "Second"})
	fresh, err := service.Counts(context.Background(), actor, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts after the insert: %v", err)
	}
	if fresh.Scope.All != 2 {
		t.Errorf("all = %d, want the committed second case counted immediately", fresh.Scope.All)
	}
}

func TestCountsFollowMutations(t *testing.T) {
	service, db := newTestService(t, 50)
	analystID := createUser(t, db, "analyst-cache@example.com", "ANALYST")
	actor := Actor{
		UserID:    analystID,
		SessionID: testSessionID,
		RequestID: "request-cache-1",
		IP:        net.ParseIP("192.0.2.10"),
	}
	first := insertCase(t, db, caseFixture{Title: "First"})
	second := insertCase(t, db, caseFixture{Title: "Second"})

	initial, err := service.Counts(context.Background(), analystID, ListFilter{}, "")
	if err != nil {
		t.Fatalf("initial Counts: %v", err)
	}
	if initial.Status.Open != 2 || initial.Status.InProgress != 0 || initial.Status.Closed != 0 {
		t.Fatalf("initial counts = %+v, want 2 open / 0 in_progress / 0 closed", initial.Status)
	}

	assigned, err := service.Assign(context.Background(), actor, first.ID, &analystID, first.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}
	afterAssign, err := service.Counts(context.Background(), analystID, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts after Assign: %v", err)
	}
	if afterAssign.Status.Open != 1 || afterAssign.Status.InProgress != 1 {
		t.Errorf("after Assign counts = %+v, want 1 open / 1 in_progress", afterAssign.Status)
	}

	_, err = service.Close(context.Background(), actor, assigned.ID, CloseRequest{
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonFalsePositive,
		Conclusion:    "Not malicious.",
		Version:       assigned.Version,
	})
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	afterClose, err := service.Counts(context.Background(), analystID, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts after Close: %v", err)
	}
	if afterClose.Status.Open != 1 || afterClose.Status.InProgress != 0 || afterClose.Status.Closed != 1 {
		t.Errorf("after Close counts = %+v, want 1 open / 0 in_progress / 1 closed", afterClose.Status)
	}

	_, err = service.BulkClose(context.Background(), actor, BulkCloseRequest{
		Cases:         []BulkCloseCase{{ID: second.ID, Version: second.Version}},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonFalsePositive,
		Conclusion:    "Bulk closed.",
	})
	if err != nil {
		t.Fatalf("BulkClose: %v", err)
	}
	afterBulkClose, err := service.Counts(context.Background(), analystID, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts after BulkClose: %v", err)
	}
	if afterBulkClose.Status.Open != 0 || afterBulkClose.Status.Closed != 2 {
		t.Errorf("after BulkClose counts = %+v, want 0 open / 2 closed", afterBulkClose.Status)
	}

	alertID := insertAlert(t, db, "brute-force", "New alert", alerts.SeverityHigh)
	runAlertCreated(t, service, db, alerts.NewAlert{
		ID:           alertID,
		DetectionID:  "brute-force",
		Title:        "New alert",
		Severity:     alerts.SeverityHigh,
		FirstEventAt: testFirstEventAt,
		LastEventAt:  testLastEventAt,
	})
	afterAlert, err := service.Counts(context.Background(), analystID, ListFilter{}, "")
	if err != nil {
		t.Fatalf("Counts after AlertCreated: %v", err)
	}
	if afterAlert.Status.Open != 1 || afterAlert.Status.Closed != 2 {
		t.Errorf("after AlertCreated counts = %+v, want 1 open / 2 closed", afterAlert.Status)
	}
}

func TestCountsUseResolvedTimeRange(t *testing.T) {
	service, db := newTestService(t, 50)
	actor := createUser(t, db, "actor@example.com", "ANALYST")
	insertCase(t, db, caseFixture{Title: "Recent", LastEventAt: testNow.Add(-30 * time.Minute)})
	insertCase(t, db, caseFixture{Title: "Edge", LastEventAt: testNow.Add(-23 * time.Hour)})

	firstFrom := testNow.Add(-24 * time.Hour)
	firstFilter := ListFilter{
		FromExpression: "now-24h", ToExpression: "now",
		From: &firstFrom, To: timePointer(testNow), TimeField: TimeFieldLastEventAt,
	}
	first, err := service.Counts(context.Background(), actor, firstFilter, "")
	if err != nil {
		t.Fatalf("Counts first call: %v", err)
	}
	if first.Scope.All != 2 {
		t.Fatalf("first all = %d, want 2", first.Scope.All)
	}

	secondFilter := firstFilter
	secondFrom := firstFrom.Add(2 * time.Hour)
	secondFilter.From = &secondFrom
	secondFilter.To = timePointer(testNow.Add(2 * time.Hour))
	second, err := service.Counts(context.Background(), actor, secondFilter, "")
	if err != nil {
		t.Fatalf("Counts second call: %v", err)
	}
	if second.Scope.All != 1 {
		t.Errorf("second all = %d, want 1 for the request's resolved range", second.Scope.All)
	}
}

func TestHistogramAutoInterval(t *testing.T) {
	service, db := newTestService(t, 50)
	insertCase(t, db, caseFixture{
		Title: "High late", Severity: string(alerts.SeverityHigh), LastEventAt: testNow.Add(-23 * time.Hour),
	})
	insertCase(t, db, caseFixture{
		Title: "Medium", Severity: string(alerts.SeverityMedium), LastEventAt: testNow.Add(-12 * time.Hour),
	})
	insertCase(t, db, caseFixture{
		Title: "Low", Severity: string(alerts.SeverityLow), LastEventAt: testNow.Add(-time.Hour),
	})
	insertCase(t, db, caseFixture{
		Title: "High recent", Severity: string(alerts.SeverityHigh), LastEventAt: testNow.Add(-time.Hour),
	})

	filter := ListFilter{
		From: timePointer(testNow.Add(-24 * time.Hour)), To: timePointer(testNow),
		TimeField: TimeFieldLastEventAt,
	}
	histogram, err := service.Histogram(context.Background(), "", filter)
	if err != nil {
		t.Fatalf("Histogram: %v", err)
	}
	if histogram.Interval != "30m" {
		t.Errorf("interval = %q, want 30m for 24 hours", histogram.Interval)
	}
	if len(histogram.Buckets) != 48 && len(histogram.Buckets) != 49 {
		t.Errorf("bucket count = %d, want 48 or 49", len(histogram.Buckets))
	}
	if histogram.Buckets[0].Start.After(*filter.From) {
		t.Errorf("first bucket starts at %v, want at or before %v", histogram.Buckets[0].Start, *filter.From)
	}
	if !histogram.Buckets[len(histogram.Buckets)-1].Start.Before(*filter.To) {
		t.Errorf("last bucket starts at or after to")
	}

	var high, medium, low, total int64
	emptyBuckets := 0
	for _, bucket := range histogram.Buckets {
		high += bucket.Counts.High
		medium += bucket.Counts.Medium
		low += bucket.Counts.Low
		total += bucket.Counts.High + bucket.Counts.Medium + bucket.Counts.Low
		if bucket.Counts.High == 0 && bucket.Counts.Medium == 0 && bucket.Counts.Low == 0 {
			emptyBuckets++
		}
	}
	if emptyBuckets == 0 {
		t.Errorf("no empty buckets, want zero-filled ones")
	}
	if high != 2 || medium != 1 || low != 1 {
		t.Errorf("severity totals = %d/%d/%d, want 2/1/1", high, medium, low)
	}

	listFilter := filter
	listFilter.Limit = intPointer(MaxListLimit)
	page, err := service.List(context.Background(), "", listFilter)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if total != int64(len(page.Items)) {
		t.Errorf("bucket total = %d, want the list count %d", total, len(page.Items))
	}
}

func TestHistogramRequiresRange(t *testing.T) {
	service, _ := newTestService(t, 50)

	_, err := service.Histogram(context.Background(), "", ListFilter{To: timePointer(testNow)})
	expectValidationError(t, err, "from")
	_, err = service.Histogram(context.Background(), "", ListFilter{From: timePointer(testNow.Add(-time.Hour))})
	expectValidationError(t, err, "to")
	_, err = service.Histogram(context.Background(), "", ListFilter{
		From: timePointer(testNow.Add(-1001 * 24 * time.Hour)), To: timePointer(testNow),
	})
	expectValidationError(t, err, "from")
}

// insertBulkCases inserts count cases of one status, each one minute apart,
// ending at lastEventAt.
func insertBulkCases(t *testing.T, db *gorm.DB, count int, status string, lastEventAt time.Time) {
	t.Helper()
	err := db.Exec(`
		INSERT INTO cases (title, status, severity, detection_id, outcome, closure_reason,
		                   first_event_at, last_event_at, closed_at, created_at)
		SELECT 'Bulk ' || series, ?, 'HIGH', 'bulk',
		       CASE WHEN ? = 'CLOSED' THEN 'ACCEPTED' END,
		       CASE WHEN ? = 'CLOSED' THEN 'OTHER' END,
		       ?::timestamptz - make_interval(mins => series::int),
		       ?::timestamptz - make_interval(mins => series::int),
		       CASE WHEN ? = 'CLOSED'
		            THEN ?::timestamptz - make_interval(mins => series::int) END,
		       ?::timestamptz - make_interval(mins => series::int)
		FROM generate_series(1, ?) AS series`,
		status, status, status, lastEventAt, lastEventAt, status, lastEventAt, lastEventAt, count).Error
	if err != nil {
		t.Fatalf("insert %d %s cases: %v", count, status, err)
	}
}

func TestAssignInvalidCaseID(t *testing.T) {
	service, _ := newTestService(t, 50)
	analyst := "00000000-0000-0000-0000-000000000001"

	_, err := service.Assign(context.Background(), testActor(analyst), "not-a-uuid", &analyst, 1)
	if !errors.Is(err, ErrCaseNotFound) {
		t.Fatalf("error = %v, want ErrCaseNotFound", err)
	}
}

// TestAlertWriterOpensAndMovesCase drives the case hooks through pipeline's
// real alert writer, as the detect command does.
func TestAlertWriterOpensAndMovesCase(t *testing.T) {
	service, db := newTestService(t, 50)
	writer := &alerts.Service{Hooks: service}
	policy := alerts.Policy{Mode: alerts.ModeMerge, CoalesceWindow: 15 * time.Minute, MaxAlertSpan: time.Hour}
	runID := insertDetectionRun(t, db, "brute-force")
	ensureEnabledRuntime(t, db, "brute-force")

	firstEventAt := testNow.Add(-10 * time.Minute)
	created := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", "identity-1", "doc-1", firstEventAt))
	if created.Action != alerts.ActionCreated || created.AlertID == "" {
		t.Fatalf("first apply = %+v, want a created alert", created)
	}
	opened := loadCaseForAlert(t, db, created.AlertID)
	if opened.Title != "Brute force" || opened.Status != StatusOpen {
		t.Errorf("case = %q/%q, want Brute force/OPEN", opened.Title, opened.Status)
	}
	if !opened.LastEventAt.Equal(firstEventAt) {
		t.Errorf("case last event = %v, want %v", opened.LastEventAt, firstEventAt)
	}

	laterEventAt := testNow.Add(-5 * time.Minute)
	merged := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", "identity-1", "doc-2", laterEventAt))
	if merged.Action != alerts.ActionMerged || merged.AlertID != created.AlertID {
		t.Fatalf("second apply = %+v, want a merge into %q", merged, created.AlertID)
	}
	moved := loadCaseForAlert(t, db, created.AlertID)
	if !moved.LastEventAt.Equal(laterEventAt) {
		t.Errorf("case last event after the retrigger = %v, want %v", moved.LastEventAt, laterEventAt)
	}
	if moved.Version != opened.Version {
		t.Errorf("case version = %d after a retrigger, want %d unchanged", moved.Version, opened.Version)
	}
	if !moved.LastActivityAt.After(opened.LastActivityAt) {
		t.Errorf("case last activity = %v after a retrigger, want later than %v",
			moved.LastActivityAt, opened.LastActivityAt)
	}
}

// TestCaseRateGuardrailShadowsDetection drives the guardrail through the alert
// writer: the crossing alert still gets a case, and pipeline shadows the
// detection with exactly one outbox row.
func TestCaseRateGuardrailShadowsDetection(t *testing.T) {
	service, db := newTestService(t, 1)
	writer := &alerts.Service{Hooks: service}
	policy := alerts.Policy{Mode: alerts.ModeMerge, CoalesceWindow: 15 * time.Minute, MaxAlertSpan: time.Hour}
	runID := insertDetectionRun(t, db, "det-guardrail")
	ensureEnabledRuntime(t, db, "det-guardrail")

	first := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "det-guardrail", "identity-a", "doc-1", testNow.Add(-10*time.Minute)))
	if first.Action != alerts.ActionCreated || first.GuardrailTripped {
		t.Fatalf("first apply = %+v, want a created alert without a guardrail crossing", first)
	}
	second := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "det-guardrail", "identity-b", "doc-2", testNow.Add(-5*time.Minute)))
	if second.Action != alerts.ActionCreated || !second.GuardrailTripped {
		t.Fatalf("second apply = %+v, want the guardrail crossing", second)
	}

	runtime := loadDetectionRuntime(t, db, "det-guardrail")
	if runtime.Status != string(alerts.RuntimeStatusShadow) {
		t.Errorf("detection status = %q, want %q", runtime.Status, alerts.RuntimeStatusShadow)
	}
	if runtime.Reason == nil || *runtime.Reason != "case_rate_exceeded" {
		t.Errorf("detection reason = %v, want case_rate_exceeded", runtime.Reason)
	}

	if events := countRows(t, db, "event_outbox WHERE type = ?", outbox.TypeDetectionStatusChanged); events != 1 {
		t.Errorf("detection.status_changed outbox rows = %d, want 1", events)
	}

	// Every alert still opens its case, including the one that crossed.
	loadCaseForAlert(t, db, first.AlertID)
	loadCaseForAlert(t, db, second.AlertID)
}

// insertDetectionRun registers the finished run the proposals reference.
func insertDetectionRun(t *testing.T, db *gorm.DB, detectionID string) string {
	t.Helper()
	var runID string
	err := db.Raw(`
		INSERT INTO detection_runs (detection_id, detection_version, status,
		                            window_start, window_end, revision, started_at)
		VALUES (?, '2026.11.15', 'OK', ?, ?, 1, ?)
		RETURNING id::text AS id`,
		detectionID, testNow.Add(-2*time.Hour), testNow, testNow.Add(-2*time.Hour)).Scan(&runID).Error
	if err != nil {
		t.Fatalf("insert detection run: %v", err)
	}
	return runID
}

func ensureEnabledRuntime(t *testing.T, db *gorm.DB, detectionID string) {
	t.Helper()
	if err := alerts.EnsureRuntime(db, detectionID, string(alerts.RuntimeStatusEnabled)); err != nil {
		t.Fatalf("ensure detection runtime: %v", err)
	}
}

// alertProposal builds one proposal the way the detection runner does.
func alertProposal(runID, detectionID, identityHash, documentID string, eventTime time.Time) alerts.Proposal {
	userName := "alice"
	subject := ocsf.NewAuthentication(eventTime, ocsf.ActivityLogon)
	auth, _ := subject.AsAuthentication()
	auth.User.Name = "alice"
	auth.DstEndpoint.Hostname = "web01"
	auth.StatusID = ocsf.StatusFailure
	return alerts.Proposal{
		DetectionID:           detectionID,
		DetectionVersion:      "2026.11.15",
		DetectionRunID:        runID,
		IdentityHash:          identityHash,
		IdentitySchemaVersion: 1,
		Identity:              map[string]*string{"user.name": &userName},
		Subject:               subject,
		Summary:               "Brute force",
		Details:               map[string]string{},
		Severity:              alerts.SeverityHigh,
		Evidence: []alerts.Evidence{{
			SourceKey: dataset.SourceKey{FetcherInstanceID: "fetcher-1", Index: "auth", DocumentID: documentID},
			EventTime: eventTime,
		}},
	}
}

func applyAlertProposal(t *testing.T, db *gorm.DB, writer *alerts.Service, policy alerts.Policy, proposal alerts.Proposal) alerts.Outcome {
	t.Helper()
	var outcome alerts.Outcome
	err := db.Transaction(func(tx *gorm.DB) error {
		var applyErr error
		outcome, applyErr = writer.Apply(context.Background(), tx, policy, proposal)
		return applyErr
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return outcome
}

type detectionRuntimeState struct {
	Status string  `gorm:"column:status"`
	Reason *string `gorm:"column:reason"`
}

func loadDetectionRuntime(t *testing.T, db *gorm.DB, detectionID string) detectionRuntimeState {
	t.Helper()
	var runtime detectionRuntimeState
	err := db.Raw("SELECT status, reason FROM detection_runtime WHERE detection_id = ?",
		detectionID).Scan(&runtime).Error
	if err != nil {
		t.Fatalf("load detection runtime %q: %v", detectionID, err)
	}
	return runtime
}

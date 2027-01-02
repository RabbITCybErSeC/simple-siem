package cases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/outbox"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
)

// alertState is the alert data close assertions read.
type alertState struct {
	Status          string  `gorm:"column:status"`
	Version         int     `gorm:"column:version"`
	EvidenceCount   int     `gorm:"column:evidence_count"`
	PreviousAlertID *string `gorm:"column:previous_alert_id"`
}

// caseAlertDisposition is the pair case_alerts carries for one alert.
type caseAlertDisposition struct {
	Outcome       *string `gorm:"column:outcome"`
	ClosureReason *string `gorm:"column:closure_reason"`
}

// pausingHooks delegates to the case service, but EvidenceAdded first
// signals paused and blocks until release is closed.
type pausingHooks struct {
	*Service
	paused  chan struct{}
	release chan struct{}
}

func (hooks *pausingHooks) EvidenceAdded(ctx context.Context, tx *gorm.DB, alertID string, lastEventAt time.Time, added int) error {
	close(hooks.paused)
	<-hooks.release
	return hooks.Service.EvidenceAdded(ctx, tx, alertID, lastEventAt, added)
}

const unknownCaseID = "019ac000-0000-7000-8000-00000000ffff"

func newCloseRequest(version int) CloseRequest {
	return CloseRequest{
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonOther,
		Conclusion:    "Closed case.",
		Version:       version,
	}
}

func expectNoCloseWrites(t *testing.T, db *gorm.DB) {
	t.Helper()
	if count := countRows(t, db, "audit_events WHERE event_name = ?", eventCaseClosed); count != 0 {
		t.Errorf("audit has %d case.closed rows, want 0", count)
	}
	if count := countRows(t, db, "event_outbox WHERE type = ?", outbox.TypeCaseClosed); count != 0 {
		t.Errorf("outbox has %d case.closed rows, want 0", count)
	}
}

func closeAudits(t *testing.T, db *gorm.DB, caseID string) []audit.Event {
	t.Helper()
	events, _, err := audit.List(context.Background(), db, audit.Filter{
		EventName: eventCaseClosed, TargetType: "CASE", TargetID: caseID,
	}, 1, 100)
	if err != nil {
		t.Fatalf("read case.closed audit events: %v", err)
	}
	return events
}

func loadAlertState(t *testing.T, db *gorm.DB, alertID string) alertState {
	t.Helper()
	var state alertState
	err := db.Raw(`
		SELECT status, version, evidence_count, previous_alert_id::text AS previous_alert_id
		FROM alerts WHERE id = ?`, alertID).Scan(&state).Error
	if err != nil {
		t.Fatalf("load alert %q: %v", alertID, err)
	}
	return state
}

// waitForBlockedLock waits until PostgreSQL reports an ungranted lock held by
// a backend of this test's database, so a lock-order test acts only while one
// transaction really waits on another. A row-lock wait shows as a
// transactionid lock with no database, so the waiting backend names the
// database.
func waitForBlockedLock(t *testing.T, db *gorm.DB) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var blocked int64
		if err := db.Raw(`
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

func loadCaseCloseState(t *testing.T, db *gorm.DB, caseID string) caseRow {
	t.Helper()
	var stored caseRow
	err := db.Raw(`
		SELECT id::text AS id, case_number, status, outcome, closure_reason, conclusion,
		       closed_at, closed_by::text AS closed_by, version, last_activity_at, updated_at
		FROM cases
		WHERE id = ?`, caseID).Scan(&stored).Error
	if err != nil {
		t.Fatalf("load case %q: %v", caseID, err)
	}
	return stored
}

func loadCaseAlertDisposition(t *testing.T, db *gorm.DB, caseID, alertID string) caseAlertDisposition {
	t.Helper()
	var disposition caseAlertDisposition
	err := db.Raw(
		"SELECT outcome, closure_reason FROM case_alerts WHERE case_id = ? AND alert_id = ?",
		caseID, alertID,
	).Scan(&disposition).Error
	if err != nil {
		t.Fatalf("load disposition of alert %q: %v", alertID, err)
	}
	return disposition
}

func closeDispositions(count int) []AlertDisposition {
	dispositions := make([]AlertDisposition, count)
	for index := range dispositions {
		dispositions[index] = AlertDisposition{
			AlertID:       fmt.Sprintf("019ac000-0000-7000-8000-%012d", index),
			Outcome:       OutcomeAccepted,
			ClosureReason: ClosureReasonOther,
		}
	}
	return dispositions
}

func TestCloseValidation(t *testing.T) {
	service, db := newTestService(t, 50)
	valid := newCloseRequest(1)
	modify := func(change func(*CloseRequest)) CloseRequest {
		request := valid
		change(&request)
		return request
	}
	repeated := closeDispositions(2)
	repeated[1].AlertID = repeated[0].AlertID
	unknownOutcome := closeDispositions(1)
	unknownOutcome[0].Outcome = "X"
	mergedReason := closeDispositions(1)
	mergedReason[0].ClosureReason = ClosureReasonMerged

	tests := []struct {
		name      string
		request   CloseRequest
		parameter string
	}{
		{"empty outcome", modify(func(request *CloseRequest) { request.Outcome = "" }), "outcome"},
		{"unknown outcome", modify(func(request *CloseRequest) { request.Outcome = "BENIGN" }), "outcome"},
		{"merged reason", modify(func(request *CloseRequest) { request.ClosureReason = ClosureReasonMerged }), "closureReason"},
		{"empty reason", modify(func(request *CloseRequest) { request.ClosureReason = "" }), "closureReason"},
		{"unknown reason", modify(func(request *CloseRequest) { request.ClosureReason = "other" }), "closureReason"},
		{"blank conclusion", modify(func(request *CloseRequest) { request.Conclusion = "   \n\t " }), "conclusion"},
		{"long conclusion", modify(func(request *CloseRequest) {
			request.Conclusion = strings.Repeat("a", MaxConclusionRunes+1)
		}), "conclusion"},
		{"nul conclusion", modify(func(request *CloseRequest) { request.Conclusion = "case\x00closed" }), "conclusion"},
		{"bell conclusion", modify(func(request *CloseRequest) { request.Conclusion = "case\x07closed" }), "conclusion"},
		{"invalid utf8 conclusion", modify(func(request *CloseRequest) { request.Conclusion = "case\xffclosed" }), "conclusion"},
		{"nel conclusion", modify(func(request *CloseRequest) { request.Conclusion = "case\u0085closed" }), "conclusion"},
		{"csi conclusion", modify(func(request *CloseRequest) { request.Conclusion = "case\u009bclosed" }), "conclusion"},
		{"left-to-right embedding conclusion", modify(func(request *CloseRequest) {
			request.Conclusion = "text \u202a more"
		}), "conclusion"},
		{"right-to-left override conclusion", modify(func(request *CloseRequest) {
			request.Conclusion = "text \u202e more"
		}), "conclusion"},
		{"left-to-right isolate conclusion", modify(func(request *CloseRequest) {
			request.Conclusion = "text \u2066 more"
		}), "conclusion"},
		{"pop directional isolate conclusion", modify(func(request *CloseRequest) {
			request.Conclusion = "text \u2069 more"
		}), "conclusion"},
		{"too many dispositions", modify(func(request *CloseRequest) {
			request.AlertDispositions = closeDispositions(MaxAlertDispositions + 1)
		}), "alertDispositions"},
		{"repeated disposition", modify(func(request *CloseRequest) { request.AlertDispositions = repeated }), "alertDispositions"},
		{"malformed disposition", modify(func(request *CloseRequest) {
			request.AlertDispositions = []AlertDisposition{{
				AlertID: "abc", Outcome: OutcomeAccepted, ClosureReason: ClosureReasonOther,
			}}
		}), "alertDispositions"},
		{"unknown disposition outcome", modify(func(request *CloseRequest) {
			request.AlertDispositions = unknownOutcome
		}), "alertDispositions"},
		{"merged disposition reason", modify(func(request *CloseRequest) {
			request.AlertDispositions = mergedReason
		}), "alertDispositions"},
		{"zero version", modify(func(request *CloseRequest) { request.Version = 0 }), "version"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := service.Close(context.Background(), testActor(unknownCaseID), unknownCaseID, test.request)
			expectValidationError(t, err, test.parameter)
			expectNoCloseWrites(t, db)
		})
	}

	accepted := newCloseRequest(1)
	accepted.Conclusion = strings.Repeat("😀", 4999) + "\t\n\r" + strings.Repeat("😀", 4998)
	_, err := service.Close(context.Background(), testActor(unknownCaseID), unknownCaseID, accepted)
	var validation ValidationError
	if errors.As(err, &validation) {
		t.Errorf("boundary conclusion error = %v, want it to pass validation", err)
	}
	expectNoCloseWrites(t, db)

	joined := newCloseRequest(1)
	joined.Conclusion = "José \u200d\u00adtest"
	_, err = service.Close(context.Background(), testActor(unknownCaseID), unknownCaseID, joined)
	if errors.As(err, &validation) {
		t.Errorf("joiner conclusion error = %v, want it to pass validation", err)
	}
	expectNoCloseWrites(t, db)
}

func TestBulkCloseValidation(t *testing.T) {
	service, db := newTestService(t, 50)
	validCase := BulkCloseCase{ID: "019ac000-0000-7000-8000-000000000001", Version: 1}
	valid := BulkCloseRequest{
		Cases:         []BulkCloseCase{validCase},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonOther,
		Conclusion:    "Bulk closed.",
	}
	modify := func(change func(*BulkCloseRequest)) BulkCloseRequest {
		request := valid
		change(&request)
		return request
	}
	tooMany := make([]BulkCloseCase, MaxBulkCloseCases+1)
	for index := range tooMany {
		tooMany[index] = BulkCloseCase{
			ID:      fmt.Sprintf("019ac000-0000-7000-8000-%012d", index),
			Version: 1,
		}
	}

	tests := []struct {
		name      string
		request   BulkCloseRequest
		parameter string
	}{
		{"empty list", modify(func(request *BulkCloseRequest) { request.Cases = nil }), "cases"},
		{"too many cases", modify(func(request *BulkCloseRequest) { request.Cases = tooMany }), "cases"},
		{"repeated case", modify(func(request *BulkCloseRequest) {
			request.Cases = []BulkCloseCase{validCase, validCase}
		}), "cases"},
		{"malformed case id", modify(func(request *BulkCloseRequest) {
			request.Cases = []BulkCloseCase{{ID: "abc", Version: 1}}
		}), "cases"},
		{"zero version", modify(func(request *BulkCloseRequest) {
			request.Cases = []BulkCloseCase{{ID: validCase.ID, Version: 0}}
		}), "cases"},
		{"merged reason", modify(func(request *BulkCloseRequest) {
			request.ClosureReason = ClosureReasonMerged
		}), "closureReason"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := service.BulkClose(context.Background(), testActor(unknownCaseID), test.request)
			expectValidationError(t, err, test.parameter)
			expectNoCloseWrites(t, db)
		})
	}
}

func TestCloseWithDefaults(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, alertID, opened := openAlertCase(t, service, db, "brute-force", "Brute force")
	assigned, err := service.Assign(context.Background(), testActor(analyst), opened.ID, &analyst, opened.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}
	alertBefore := loadAlertState(t, db, alertID)

	detail, err := service.Close(context.Background(), testActor(analyst), opened.ID, CloseRequest{
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonAuthorizedActivity,
		Conclusion:    "  Pentest SEC-41.  ",
		Version:       assigned.Version,
	})
	if err != nil {
		t.Fatalf("Close: %v", err)
	}

	if detail.Status != StatusClosed {
		t.Errorf("status = %q, want %q", detail.Status, StatusClosed)
	}
	if detail.Version != assigned.Version+1 {
		t.Errorf("version = %d, want %d", detail.Version, assigned.Version+1)
	}
	if detail.ClosedBy == nil || detail.ClosedBy.ID != analyst {
		t.Errorf("closed by = %+v, want %q", detail.ClosedBy, analyst)
	}
	if detail.ClosedAt == nil {
		t.Error("closed at is unset")
	}
	if detail.Conclusion == nil || *detail.Conclusion != "Pentest SEC-41." {
		t.Errorf("conclusion = %v, want the trimmed text", detail.Conclusion)
	}
	if detail.Assignee == nil || detail.Assignee.ID != analyst {
		t.Errorf("assignee = %+v, want the unchanged %q", detail.Assignee, analyst)
	}

	alertAfter := loadAlertState(t, db, alertID)
	if alertAfter.Status != "CLOSED" || alertAfter.Version != alertBefore.Version+1 {
		t.Errorf("alert = %q version %d, want CLOSED version %d",
			alertAfter.Status, alertAfter.Version, alertBefore.Version+1)
	}
	disposition := loadCaseAlertDisposition(t, db, opened.ID, alertID)
	if disposition.Outcome == nil || *disposition.Outcome != OutcomeAccepted {
		t.Errorf("alert outcome = %v, want %s", disposition.Outcome, OutcomeAccepted)
	}
	if disposition.ClosureReason == nil || *disposition.ClosureReason != ClosureReasonAuthorizedActivity {
		t.Errorf("alert closure reason = %v, want %s", disposition.ClosureReason, ClosureReasonAuthorizedActivity)
	}

	audits := closeAudits(t, db, opened.ID)
	if len(audits) != 1 {
		t.Fatalf("audit has %d case.closed rows, want 1", len(audits))
	}
	closed := audits[0]
	if closed.ActorType != "USER" || closed.ActorID == nil || *closed.ActorID != analyst {
		t.Errorf("close actor = %s/%v, want USER/%q", closed.ActorType, closed.ActorID, analyst)
	}
	if closed.TargetType != "CASE" || closed.TargetID != opened.ID {
		t.Errorf("close target = %s/%s, want CASE/%s", closed.TargetType, closed.TargetID, opened.ID)
	}
	if closed.Action != "close" {
		t.Errorf("close action = %q, want close", closed.Action)
	}
	wantChanges := map[string]any{
		"from":          StatusInProgress,
		"to":            StatusClosed,
		"outcome":       OutcomeAccepted,
		"closureReason": ClosureReasonAuthorizedActivity,
		"alertCount":    float64(1),
		"overrides":     []any{},
	}
	if !reflect.DeepEqual(closed.Changes, wantChanges) {
		t.Errorf("close changes = %v, want %v", closed.Changes, wantChanges)
	}
	encoded, err := json.Marshal(closed.Changes)
	if err != nil {
		t.Fatalf("encode close changes: %v", err)
	}
	if strings.Contains(string(encoded), "SEC-41") {
		t.Errorf("close changes hold the conclusion text: %s", encoded)
	}

	events := outboxEventsOfType(t, db, outbox.TypeCaseClosed)
	if len(events) != 1 {
		t.Fatalf("outbox has %d case.closed rows, want 1", len(events))
	}
	event := events[0]
	if event.SubjectType != "case" || event.SubjectID != opened.ID || event.Version != 1 {
		t.Errorf("case.closed subject = %s/%s version %d, want case/%s version 1",
			event.SubjectType, event.SubjectID, event.Version, opened.ID)
	}
	var eventActor outbox.Actor
	if err := json.Unmarshal(event.Actor, &eventActor); err != nil {
		t.Fatalf("decode case.closed actor: %v", err)
	}
	if eventActor != (outbox.Actor{Type: outbox.ActorUser, ID: analyst}) {
		t.Errorf("case.closed actor = %+v, want the analyst", eventActor)
	}
	wantPayload := map[string]any{
		"caseId":        opened.ID,
		"caseNumber":    float64(opened.CaseNumber),
		"outcome":       OutcomeAccepted,
		"closureReason": ClosureReasonAuthorizedActivity,
		"alertCount":    float64(1),
		"link":          testPublicURL + "/cases/" + strconv.FormatInt(opened.CaseNumber, 10),
	}
	if payload := decodeObject(t, event.Payload); !reflect.DeepEqual(payload, wantPayload) {
		t.Errorf("case.closed payload = %v, want %v", payload, wantPayload)
	}
}

func TestCloseOpenCase(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{Title: "Open case"})

	detail, err := service.Close(context.Background(), testActor(analyst), stored.ID, newCloseRequest(stored.Version))
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	if detail.Status != StatusClosed || detail.Version != stored.Version+1 {
		t.Errorf("detail = %q version %d, want CLOSED version %d",
			detail.Status, detail.Version, stored.Version+1)
	}
}

func TestClosePerAlertOverride(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, alertA, opened := openAlertCase(t, service, db, "brute-force", "Brute force")
	alertB := insertAlertRecord(t, db, alertFixture{DetectionID: "brute-force", Summary: "Second alert"})
	linkCaseAlert(t, db, opened.ID, alertB)
	alertABefore := loadAlertState(t, db, alertA)
	alertBBefore := loadAlertState(t, db, alertB)

	_, err := service.Close(context.Background(), testActor(analyst), opened.ID, CloseRequest{
		Outcome:       OutcomeMalicious,
		ClosureReason: ClosureReasonConfirmedThreat,
		Conclusion:    "Credential theft.",
		AlertDispositions: []AlertDisposition{{
			AlertID:       alertB,
			Outcome:       OutcomeAccepted,
			ClosureReason: ClosureReasonFalsePositive,
		}},
		Version: opened.Version,
	})
	if err != nil {
		t.Fatalf("Close: %v", err)
	}

	for alertID, before := range map[string]alertState{alertA: alertABefore, alertB: alertBBefore} {
		after := loadAlertState(t, db, alertID)
		if after.Status != "CLOSED" || after.Version != before.Version+1 {
			t.Errorf("alert %s = %q version %d, want CLOSED version %d",
				alertID, after.Status, after.Version, before.Version+1)
		}
	}
	dispositionA := loadCaseAlertDisposition(t, db, opened.ID, alertA)
	if dispositionA.Outcome == nil || *dispositionA.Outcome != OutcomeMalicious ||
		dispositionA.ClosureReason == nil || *dispositionA.ClosureReason != ClosureReasonConfirmedThreat {
		t.Errorf("alert A disposition = %v/%v, want MALICIOUS/CONFIRMED_THREAT",
			dispositionA.Outcome, dispositionA.ClosureReason)
	}
	dispositionB := loadCaseAlertDisposition(t, db, opened.ID, alertB)
	if dispositionB.Outcome == nil || *dispositionB.Outcome != OutcomeAccepted ||
		dispositionB.ClosureReason == nil || *dispositionB.ClosureReason != ClosureReasonFalsePositive {
		t.Errorf("alert B disposition = %v/%v, want ACCEPTED/FALSE_POSITIVE",
			dispositionB.Outcome, dispositionB.ClosureReason)
	}

	audits := closeAudits(t, db, opened.ID)
	if len(audits) != 1 {
		t.Fatalf("audit has %d case.closed rows, want 1", len(audits))
	}
	wantOverrides := []any{map[string]any{
		"alertId":       alertB,
		"outcome":       OutcomeAccepted,
		"closureReason": ClosureReasonFalsePositive,
	}}
	if !reflect.DeepEqual(audits[0].Changes["overrides"], wantOverrides) {
		t.Errorf("close overrides = %v, want %v", audits[0].Changes["overrides"], wantOverrides)
	}
}

func TestCloseRejectsForeignDisposition(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, alertA, caseA := openAlertCase(t, service, db, "brute-force", "Brute force")
	_, alertB, _ := openAlertCase(t, service, db, "brute-force", "Other case")
	caseBefore := loadCaseCloseState(t, db, caseA.ID)
	alertABefore := loadAlertState(t, db, alertA)
	alertBBefore := loadAlertState(t, db, alertB)

	request := newCloseRequest(caseA.Version)
	request.AlertDispositions = []AlertDisposition{{
		AlertID:       alertB,
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonFalsePositive,
	}}
	_, err := service.Close(context.Background(), testActor(analyst), caseA.ID, request)
	expectValidationError(t, err, "alertDispositions")

	caseAfter := loadCaseCloseState(t, db, caseA.ID)
	if caseAfter.Status != caseBefore.Status || caseAfter.Version != caseBefore.Version ||
		caseAfter.Outcome != nil || caseAfter.ClosureReason != nil ||
		caseAfter.Conclusion != nil || caseAfter.ClosedAt != nil {
		t.Errorf("case changed to %q version %d outcome %v reason %v conclusion %v closed at %v",
			caseAfter.Status, caseAfter.Version, caseAfter.Outcome, caseAfter.ClosureReason,
			caseAfter.Conclusion, caseAfter.ClosedAt)
	}
	for alertID, before := range map[string]alertState{alertA: alertABefore, alertB: alertBBefore} {
		after := loadAlertState(t, db, alertID)
		if after.Status != "OPEN" || after.Version != before.Version {
			t.Errorf("alert %s = %q version %d, want OPEN version %d",
				alertID, after.Status, after.Version, before.Version)
		}
	}
	disposition := loadCaseAlertDisposition(t, db, caseA.ID, alertA)
	if disposition.Outcome != nil || disposition.ClosureReason != nil {
		t.Errorf("alert A disposition = %v/%v, want none", disposition.Outcome, disposition.ClosureReason)
	}
	expectNoCloseWrites(t, db)
}

func TestCloseClosedCase(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCase(t, db, caseFixture{Title: "Close twice"})

	closed, err := service.Close(context.Background(), testActor(analyst), stored.ID, newCloseRequest(stored.Version))
	if err != nil {
		t.Fatalf("first Close: %v", err)
	}
	for _, version := range []int{closed.Version, stored.Version} {
		_, err := service.Close(context.Background(), testActor(analyst), stored.ID, newCloseRequest(version))
		if !errors.Is(err, ErrCaseClosed) {
			t.Fatalf("Close at version %d error = %v, want ErrCaseClosed", version, err)
		}
	}
	if audits := closeAudits(t, db, stored.ID); len(audits) != 1 {
		t.Errorf("audit has %d case.closed rows, want 1", len(audits))
	}
	if events := outboxEventsOfType(t, db, outbox.TypeCaseClosed); len(events) != 1 {
		t.Errorf("outbox has %d case.closed rows, want 1", len(events))
	}
}

func TestCloseStaleVersion(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, alertID, opened := openAlertCase(t, service, db, "brute-force", "Brute force")
	alertBefore := loadAlertState(t, db, alertID)

	_, err := service.Close(context.Background(), testActor(analyst), opened.ID, newCloseRequest(opened.Version+1))
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("error = %v, want ErrVersionConflict", err)
	}
	after := loadCaseCloseState(t, db, opened.ID)
	if after.Status != StatusOpen || after.Version != opened.Version {
		t.Errorf("case = %q version %d, want OPEN version %d", after.Status, after.Version, opened.Version)
	}
	alertAfter := loadAlertState(t, db, alertID)
	if alertAfter.Status != "OPEN" || alertAfter.Version != alertBefore.Version {
		t.Errorf("alert = %q version %d, want OPEN version %d",
			alertAfter.Status, alertAfter.Version, alertBefore.Version)
	}
	expectNoCloseWrites(t, db)
}

func TestCloseUnknownCase(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")

	_, err := service.Close(context.Background(), testActor(analyst), unknownCaseID, newCloseRequest(1))
	if !errors.Is(err, ErrCaseNotFound) {
		t.Fatalf("error = %v, want ErrCaseNotFound", err)
	}
	expectNoCloseWrites(t, db)
}

func TestCloseForbidden(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(*testing.T, *gorm.DB) string
	}{
		{"read-only user", func(t *testing.T, db *gorm.DB) string {
			return createUser(t, db, "reader@example.com", "READ_ONLY")
		}},
		{"disabled analyst", func(t *testing.T, db *gorm.DB) string {
			analyst := createUser(t, db, "disabled@example.com", "ANALYST")
			if err := db.Exec("UPDATE users SET status = 'DISABLED' WHERE id = ?", analyst).Error; err != nil {
				t.Fatalf("disable user: %v", err)
			}
			return analyst
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service, db := newTestService(t, 50)
			actorID := test.prepare(t, db)
			_, alertID, opened := openAlertCase(t, service, db, "brute-force", "Brute force")
			alertBefore := loadAlertState(t, db, alertID)

			_, err := service.Close(context.Background(), testActor(actorID), opened.ID, newCloseRequest(opened.Version))
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("error = %v, want ErrForbidden", err)
			}
			after := loadCaseCloseState(t, db, opened.ID)
			if after.Status != StatusOpen || after.Version != opened.Version {
				t.Errorf("case = %q version %d, want OPEN version %d",
					after.Status, after.Version, opened.Version)
			}
			alertAfter := loadAlertState(t, db, alertID)
			if alertAfter.Status != "OPEN" || alertAfter.Version != alertBefore.Version {
				t.Errorf("alert = %q version %d, want OPEN version %d",
					alertAfter.Status, alertAfter.Version, alertBefore.Version)
			}
			expectNoCloseWrites(t, db)
		})
	}
}

func TestCloseRollsBackOnOutboxFailure(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, alertID, opened := openAlertCase(t, service, db, "brute-force", "Brute force")
	alertBefore := loadAlertState(t, db, alertID)
	if err := db.Exec(`
		CREATE FUNCTION reject_outbox_insert() RETURNS trigger AS $$
		BEGIN
			RAISE EXCEPTION 'outbox down';
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create outbox failure function: %v", err)
	}
	if err := db.Exec(`
		CREATE TRIGGER reject_outbox_insert BEFORE INSERT ON event_outbox
		FOR EACH ROW EXECUTE FUNCTION reject_outbox_insert()`).Error; err != nil {
		t.Fatalf("create outbox failure trigger: %v", err)
	}

	_, err := service.Close(context.Background(), testActor(analyst), opened.ID, newCloseRequest(opened.Version))
	if err == nil {
		t.Fatal("Close succeeded with a failing outbox")
	}

	after := loadCaseCloseState(t, db, opened.ID)
	if after.Status != StatusOpen || after.Version != opened.Version ||
		after.Outcome != nil || after.ClosureReason != nil ||
		after.Conclusion != nil || after.ClosedAt != nil {
		t.Errorf("case changed to %q version %d outcome %v reason %v conclusion %v closed at %v",
			after.Status, after.Version, after.Outcome, after.ClosureReason,
			after.Conclusion, after.ClosedAt)
	}
	alertAfter := loadAlertState(t, db, alertID)
	if alertAfter.Status != "OPEN" || alertAfter.Version != alertBefore.Version {
		t.Errorf("alert = %q version %d, want OPEN version %d",
			alertAfter.Status, alertAfter.Version, alertBefore.Version)
	}
	disposition := loadCaseAlertDisposition(t, db, opened.ID, alertID)
	if disposition.Outcome != nil || disposition.ClosureReason != nil {
		t.Errorf("disposition = %v/%v, want none", disposition.Outcome, disposition.ClosureReason)
	}
	expectNoCloseWrites(t, db)
}

func TestBulkClosePartialFailure(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	caseA := insertCase(t, db, caseFixture{Title: "Case A"})
	assignedA, err := service.Assign(context.Background(), testActor(analyst), caseA.ID, &analyst, caseA.Version)
	if err != nil {
		t.Fatalf("assign case A: %v", err)
	}
	caseB := insertCase(t, db, caseFixture{Title: "Case B"})
	if err := db.Exec("UPDATE cases SET version = 5 WHERE id = ?", caseB.ID).Error; err != nil {
		t.Fatalf("bump case B version: %v", err)
	}
	caseC := insertCase(t, db, caseFixture{Title: "Case C"})
	closedC, err := service.Close(context.Background(), testActor(analyst), caseC.ID, newCloseRequest(caseC.Version))
	if err != nil {
		t.Fatalf("close case C: %v", err)
	}
	auditsBefore := countRows(t, db, "audit_events WHERE event_name = ?", eventCaseClosed)
	eventsBefore := countRows(t, db, "event_outbox WHERE type = ?", outbox.TypeCaseClosed)

	results, err := service.BulkClose(context.Background(), testActor(analyst), BulkCloseRequest{
		Cases: []BulkCloseCase{
			{ID: caseA.ID, Version: assignedA.Version},
			{ID: caseB.ID, Version: 4},
			{ID: caseC.ID, Version: closedC.Version},
			{ID: unknownCaseID, Version: 1},
		},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonAuthorizedActivity,
		Conclusion:    "Bulk close.",
	})
	if err != nil {
		t.Fatalf("BulkClose: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("results = %d, want 4", len(results))
	}

	if results[0].CaseID != caseA.ID || results[0].Status != BulkStatusClosed {
		t.Errorf("result A = %s/%s, want %s/%s", results[0].CaseID, results[0].Status, caseA.ID, BulkStatusClosed)
	}
	if results[0].Case == nil || results[0].Case.Status != StatusClosed ||
		results[0].Case.Version != assignedA.Version+1 {
		t.Errorf("result A case = %+v, want CLOSED version %d", results[0].Case, assignedA.Version+1)
	}
	if results[1].CaseID != caseB.ID || results[1].Status != BulkStatusVersionConflict {
		t.Errorf("result B = %s/%s, want %s/%s",
			results[1].CaseID, results[1].Status, caseB.ID, BulkStatusVersionConflict)
	}
	if results[1].Case == nil || results[1].Case.Status != StatusOpen || results[1].Case.Version != 5 {
		t.Errorf("result B case = %+v, want OPEN version 5", results[1].Case)
	}
	if results[2].CaseID != caseC.ID || results[2].Status != BulkStatusStateConflict {
		t.Errorf("result C = %s/%s, want %s/%s",
			results[2].CaseID, results[2].Status, caseC.ID, BulkStatusStateConflict)
	}
	if results[2].Case == nil || results[2].Case.Status != StatusClosed ||
		results[2].Case.Version != closedC.Version {
		t.Errorf("result C case = %+v, want CLOSED version %d", results[2].Case, closedC.Version)
	}
	if results[3].CaseID != unknownCaseID || results[3].Status != BulkStatusNotFound {
		t.Errorf("result D = %s/%s, want %s/%s",
			results[3].CaseID, results[3].Status, unknownCaseID, BulkStatusNotFound)
	}
	if results[3].Case != nil {
		t.Errorf("result D case = %+v, want nil", results[3].Case)
	}

	afterB := loadCaseCloseState(t, db, caseB.ID)
	if afterB.Status != StatusOpen || afterB.Version != 5 {
		t.Errorf("case B = %q version %d, want OPEN version 5", afterB.Status, afterB.Version)
	}
	if delta := countRows(t, db, "audit_events WHERE event_name = ?", eventCaseClosed) - auditsBefore; delta != 1 {
		t.Errorf("bulk close wrote %d case.closed audit rows, want 1", delta)
	}
	if delta := countRows(t, db, "event_outbox WHERE type = ?", outbox.TypeCaseClosed) - eventsBefore; delta != 1 {
		t.Errorf("bulk close wrote %d case.closed outbox rows, want 1", delta)
	}
	closedForA := 0
	for _, event := range outboxEventsOfType(t, db, outbox.TypeCaseClosed) {
		if event.SubjectID == caseA.ID {
			closedForA++
		}
	}
	if closedForA != 1 {
		t.Errorf("outbox has %d case.closed rows for case A, want 1", closedForA)
	}
}

func TestBulkClosePermissionLostMidRun(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, _, caseA := openAlertCase(t, service, db, "brute-force", "Case A")
	_, alertB, caseB := openAlertCase(t, service, db, "brute-force", "Case B")
	alertBBefore := loadAlertState(t, db, alertB)
	if err := db.Exec(fmt.Sprintf(`
		CREATE FUNCTION revoke_close_permission() RETURNS trigger AS $$
		BEGIN
			DELETE FROM user_roles WHERE user_id = '%s';
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`, analyst)).Error; err != nil {
		t.Fatalf("create revoke function: %v", err)
	}
	if err := db.Exec(fmt.Sprintf(`
		CREATE TRIGGER revoke_close_permission AFTER UPDATE ON cases
		FOR EACH ROW WHEN (NEW.id = '%s' AND NEW.status = 'CLOSED')
		EXECUTE FUNCTION revoke_close_permission()`, caseA.ID)).Error; err != nil {
		t.Fatalf("create revoke trigger: %v", err)
	}

	results, err := service.BulkClose(context.Background(), testActor(analyst), BulkCloseRequest{
		Cases: []BulkCloseCase{
			{ID: caseA.ID, Version: caseA.Version},
			{ID: caseB.ID, Version: caseB.Version},
		},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonAuthorizedActivity,
		Conclusion:    "Bulk close.",
	})
	if err != nil {
		t.Fatalf("BulkClose: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	if results[0].Status != BulkStatusClosed || results[0].Case == nil ||
		results[0].Case.Status != StatusClosed {
		t.Errorf("result A = %+v, want CLOSED with its summary", results[0])
	}
	if results[1].Status != BulkStatusForbidden || results[1].Case != nil {
		t.Errorf("result B = %+v, want FORBIDDEN without a summary", results[1])
	}

	afterB := loadCaseCloseState(t, db, caseB.ID)
	if afterB.Status != StatusOpen || afterB.Version != caseB.Version {
		t.Errorf("case B = %q version %d, want OPEN version %d",
			afterB.Status, afterB.Version, caseB.Version)
	}
	alertBAfter := loadAlertState(t, db, alertB)
	if alertBAfter.Status != "OPEN" || alertBAfter.Version != alertBBefore.Version {
		t.Errorf("alert B = %q version %d, want OPEN version %d",
			alertBAfter.Status, alertBAfter.Version, alertBBefore.Version)
	}
}

func TestBulkCloseKeepsRequestOrder(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	caseA := insertCase(t, db, caseFixture{Title: "Case A"})
	caseB := insertCase(t, db, caseFixture{Title: "Case B"})
	caseC := insertCase(t, db, caseFixture{Title: "Case C"})

	results, err := service.BulkClose(context.Background(), testActor(analyst), BulkCloseRequest{
		Cases: []BulkCloseCase{
			{ID: caseC.ID, Version: caseC.Version},
			{ID: caseA.ID, Version: caseA.Version},
			{ID: caseB.ID, Version: caseB.Version},
		},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonAuthorizedActivity,
		Conclusion:    "Bulk close.",
	})
	if err != nil {
		t.Fatalf("BulkClose: %v", err)
	}
	want := []string{caseC.ID, caseA.ID, caseB.ID}
	if len(results) != len(want) {
		t.Fatalf("results = %d, want %d", len(results), len(want))
	}
	for index, result := range results {
		if result.CaseID != want[index] || result.Status != BulkStatusClosed {
			t.Errorf("result %d = %s/%s, want %s/%s",
				index, result.CaseID, result.Status, want[index], BulkStatusClosed)
		}
	}
}

func mergePolicy() alerts.Policy {
	return alerts.Policy{Mode: alerts.ModeMerge, CoalesceWindow: 15 * time.Minute, MaxAlertSpan: time.Hour}
}

func TestCloseAfterEvidenceMergeKeepsVersion(t *testing.T) {
	service, db := newTestService(t, 50)
	writer := &alerts.Service{Hooks: service}
	policy := mergePolicy()
	runID := insertDetectionRun(t, db, "brute-force")
	ensureEnabledRuntime(t, db, "brute-force")
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	identity := "identity-close-after-merge"

	firstEventAt := testNow.Add(-10 * time.Minute)
	created := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", identity, "doc-1", firstEventAt))
	if created.Action != alerts.ActionCreated {
		t.Fatalf("first apply = %+v, want a created alert", created)
	}
	opened := loadCaseForAlert(t, db, created.AlertID)
	assigned, err := service.Assign(context.Background(), testActor(analyst), opened.ID, &analyst, opened.Version)
	if err != nil {
		t.Fatalf("Assign: %v", err)
	}

	merged := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", identity, "doc-2", testNow.Add(-5*time.Minute)))
	if merged.Action != alerts.ActionMerged || merged.AlertID != created.AlertID {
		t.Fatalf("second apply = %+v, want a merge into %q", merged, created.AlertID)
	}
	afterMerge := loadCaseForAlert(t, db, created.AlertID)
	if afterMerge.Version != assigned.Version {
		t.Fatalf("case version after the merge = %d, want %d unchanged",
			afterMerge.Version, assigned.Version)
	}

	detail, err := service.Close(context.Background(), testActor(analyst), opened.ID,
		newCloseRequest(assigned.Version))
	if err != nil {
		t.Fatalf("Close after a merge: %v", err)
	}
	if detail.Status != StatusClosed || detail.Version != assigned.Version+1 {
		t.Errorf("detail = %q version %d, want CLOSED version %d",
			detail.Status, detail.Version, assigned.Version+1)
	}
}

func TestBulkCloseActiveCases(t *testing.T) {
	service, db := newTestService(t, 50)
	writer := &alerts.Service{Hooks: service}
	policy := mergePolicy()
	runID := insertDetectionRun(t, db, "brute-force")
	ensureEnabledRuntime(t, db, "brute-force")
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")

	firstEventAt := testNow.Add(-10 * time.Minute)
	first := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", "identity-bulk-a", "doc-a1", firstEventAt))
	second := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", "identity-bulk-b", "doc-b1", firstEventAt))
	if first.Action != alerts.ActionCreated || second.Action != alerts.ActionCreated {
		t.Fatalf("creates = %+v/%+v, want two created alerts", first, second)
	}
	firstCase := loadCaseForAlert(t, db, first.AlertID)
	secondCase := loadCaseForAlert(t, db, second.AlertID)

	laterEventAt := testNow.Add(-5 * time.Minute)
	mergedFirst := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", "identity-bulk-a", "doc-a2", laterEventAt))
	mergedSecond := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", "identity-bulk-b", "doc-b2", laterEventAt))
	if mergedFirst.Action != alerts.ActionMerged || mergedSecond.Action != alerts.ActionMerged {
		t.Fatalf("merges = %+v/%+v, want two merges", mergedFirst, mergedSecond)
	}

	results, err := service.BulkClose(context.Background(), testActor(analyst), BulkCloseRequest{
		Cases: []BulkCloseCase{
			{ID: firstCase.ID, Version: firstCase.Version},
			{ID: secondCase.ID, Version: secondCase.Version},
		},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonAuthorizedActivity,
		Conclusion:    "Bulk closed after merges.",
	})
	if err != nil {
		t.Fatalf("BulkClose: %v", err)
	}
	want := []struct {
		caseID  string
		version int
	}{
		{firstCase.ID, firstCase.Version + 1},
		{secondCase.ID, secondCase.Version + 1},
	}
	if len(results) != len(want) {
		t.Fatalf("results = %d, want %d", len(results), len(want))
	}
	for index, result := range results {
		if result.CaseID != want[index].caseID || result.Status != BulkStatusClosed {
			t.Errorf("result %d = %s/%s, want %s/%s",
				index, result.CaseID, result.Status, want[index].caseID, BulkStatusClosed)
		}
		if result.Case == nil || result.Case.Status != StatusClosed ||
			result.Case.Version != want[index].version {
			t.Errorf("result %d case = %+v, want CLOSED version %d",
				index, result.Case, want[index].version)
		}
	}
}

func TestEvidenceAfterCloseOpensLinkedCase(t *testing.T) {
	service, db := newTestService(t, 50)
	writer := &alerts.Service{Hooks: service}
	policy := mergePolicy()
	runID := insertDetectionRun(t, db, "brute-force")
	ensureEnabledRuntime(t, db, "brute-force")
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	identity := "identity-recurrence"

	firstEventAt := testNow.Add(-10 * time.Minute)
	created := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", identity, "doc-1", firstEventAt))
	if created.Action != alerts.ActionCreated {
		t.Fatalf("first apply = %+v, want a created alert", created)
	}
	closedCase := loadCaseForAlert(t, db, created.AlertID)
	closed, err := service.Close(context.Background(), testActor(analyst), closedCase.ID,
		newCloseRequest(closedCase.Version))
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	closedAlert := loadAlertState(t, db, created.AlertID)
	if closedAlert.Status != "CLOSED" {
		t.Fatalf("alert status after close = %q, want CLOSED", closedAlert.Status)
	}

	recurrence := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", identity, "doc-2", firstEventAt.Add(5*time.Minute)))
	if recurrence.Action != alerts.ActionCreated || recurrence.AlertID == "" ||
		recurrence.AlertID == created.AlertID {
		t.Fatalf("recurrence apply = %+v, want a new alert", recurrence)
	}

	recurrenceAlert := loadAlertState(t, db, recurrence.AlertID)
	if recurrenceAlert.Status != "OPEN" {
		t.Errorf("recurrence alert status = %q, want OPEN", recurrenceAlert.Status)
	}
	if recurrenceAlert.PreviousAlertID == nil || *recurrenceAlert.PreviousAlertID != created.AlertID {
		t.Errorf("recurrence alert previous = %v, want %q", recurrenceAlert.PreviousAlertID, created.AlertID)
	}
	recurrenceCase := loadCaseForAlert(t, db, recurrence.AlertID)
	if recurrenceCase.ID == closedCase.ID {
		t.Fatalf("recurrence opened no new case, got %q", recurrenceCase.ID)
	}
	if recurrenceCase.PreviousCaseID == nil || *recurrenceCase.PreviousCaseID != closedCase.ID {
		t.Errorf("recurrence case previous = %v, want %q", recurrenceCase.PreviousCaseID, closedCase.ID)
	}

	newDetail, err := service.Get(context.Background(), "", recurrenceCase.ID)
	if err != nil {
		t.Fatalf("Get new case: %v", err)
	}
	if !slices.ContainsFunc(newDetail.LinkedCases, func(linked LinkedCase) bool {
		return linked.ID == closedCase.ID
	}) {
		t.Errorf("new case linked cases = %+v, want the closed %q", newDetail.LinkedCases, closedCase.ID)
	}
	closedDetail, err := service.Get(context.Background(), "", closedCase.ID)
	if err != nil {
		t.Fatalf("Get closed case: %v", err)
	}
	if !slices.ContainsFunc(closedDetail.LinkedCases, func(linked LinkedCase) bool {
		return linked.ID == recurrenceCase.ID
	}) {
		t.Errorf("closed case linked cases = %+v, want the new %q", closedDetail.LinkedCases, recurrenceCase.ID)
	}

	closedAlertAgain := loadAlertState(t, db, created.AlertID)
	if closedAlertAgain.EvidenceCount != closedAlert.EvidenceCount ||
		closedAlertAgain.Version != closedAlert.Version {
		t.Errorf("closed alert = %d evidence version %d, want %d/%d unchanged",
			closedAlertAgain.EvidenceCount, closedAlertAgain.Version,
			closedAlert.EvidenceCount, closedAlert.Version)
	}
	closedCaseAgain := loadCaseForAlert(t, db, created.AlertID)
	if closedCaseAgain.Version != closed.Version {
		t.Errorf("closed case version = %d, want %d unchanged", closedCaseAgain.Version, closed.Version)
	}
}

func TestCloseBesideRunningMerge(t *testing.T) {
	service, db := newTestService(t, 50)
	writer := &alerts.Service{Hooks: service}
	policy := mergePolicy()
	runID := insertDetectionRun(t, db, "brute-force")
	ensureEnabledRuntime(t, db, "brute-force")
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	identity := "identity-lock-order"
	firstEventAt := testNow.Add(-10 * time.Minute)
	laterEventAt := testNow.Add(-5 * time.Minute)

	created := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", identity, "doc-1", firstEventAt))
	if created.Action != alerts.ActionCreated {
		t.Fatalf("first apply = %+v, want a created alert", created)
	}
	opened := loadCaseForAlert(t, db, created.AlertID)

	hooks := &pausingHooks{Service: service, paused: make(chan struct{}), release: make(chan struct{})}
	mergeWriter := &alerts.Service{Hooks: hooks}
	mergeErrors := make(chan error, 1)
	go func() {
		mergeErrors <- db.Transaction(func(tx *gorm.DB) error {
			_, err := mergeWriter.Apply(context.Background(), tx, policy,
				alertProposal(runID, "brute-force", identity, "doc-2", laterEventAt))
			return err
		})
	}()
	select {
	case <-hooks.paused:
	case <-time.After(10 * time.Second):
		t.Fatal("the merge did not reach EvidenceAdded")
	}

	type closeOutcome struct {
		detail CaseDetail
		err    error
	}
	closed := make(chan closeOutcome, 1)
	go func() {
		detail, err := service.Close(context.Background(), testActor(analyst), opened.ID,
			newCloseRequest(opened.Version))
		closed <- closeOutcome{detail: detail, err: err}
	}()

	waitForBlockedLock(t, db)
	close(hooks.release)

	if err := <-mergeErrors; err != nil {
		t.Fatalf("merge beside close: %v", err)
	}
	result := <-closed
	if result.err != nil {
		t.Fatalf("Close beside a merge: %v", result.err)
	}
	if result.detail.Status != StatusClosed {
		t.Errorf("status = %q, want CLOSED", result.detail.Status)
	}
	caseAfter := loadCaseForAlert(t, db, created.AlertID)
	if caseAfter.Status != StatusClosed {
		t.Errorf("case status = %q, want CLOSED", caseAfter.Status)
	}
	if !caseAfter.LastEventAt.Equal(laterEventAt) {
		t.Errorf("case last event = %v, want the merged %v", caseAfter.LastEventAt, laterEventAt)
	}
	alertAfter := loadAlertState(t, db, created.AlertID)
	if alertAfter.Status != "CLOSED" {
		t.Errorf("alert status = %q, want CLOSED", alertAfter.Status)
	}
}

func TestRunBesideOpenClose(t *testing.T) {
	service, db := newTestService(t, 50)
	writer := &alerts.Service{Hooks: service}
	policy := mergePolicy()
	runID := insertDetectionRun(t, db, "brute-force")
	ensureEnabledRuntime(t, db, "brute-force")
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	identity := "identity-open-close"
	firstEventAt := testNow.Add(-10 * time.Minute)
	laterEventAt := testNow.Add(-5 * time.Minute)

	created := applyAlertProposal(t, db, writer, policy,
		alertProposal(runID, "brute-force", identity, "doc-1", firstEventAt))
	if created.Action != alerts.ActionCreated {
		t.Fatalf("first apply = %+v, want a created alert", created)
	}
	opened := loadCaseForAlert(t, db, created.AlertID)

	tx := db.Begin()
	if tx.Error != nil {
		t.Fatalf("begin close transaction: %v", tx.Error)
	}
	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()
	request := newCloseRequest(opened.Version)
	if err := service.closeCase(tx, testActor(analyst), opened.ID, request); err != nil {
		t.Fatalf("hold the close open: %v", err)
	}

	type runOutcome struct {
		outcome alerts.Outcome
		err     error
	}
	runs := make(chan runOutcome, 1)
	go func() {
		var outcome alerts.Outcome
		err := db.Transaction(func(runTx *gorm.DB) error {
			var applyErr error
			outcome, applyErr = writer.Apply(context.Background(), runTx, policy,
				alertProposal(runID, "brute-force", identity, "doc-2", laterEventAt))
			return applyErr
		})
		runs <- runOutcome{outcome: outcome, err: err}
	}()

	waitForBlockedLock(t, db)
	if err := tx.Commit().Error; err != nil {
		t.Fatalf("commit the close: %v", err)
	}
	committed = true

	result := <-runs
	if result.err != nil {
		t.Fatalf("run beside the open close: %v", result.err)
	}
	if result.outcome.Action != alerts.ActionCreated {
		t.Fatalf("run outcome = %+v, want a created alert", result.outcome)
	}
	recurrenceAlert := loadAlertState(t, db, result.outcome.AlertID)
	if recurrenceAlert.PreviousAlertID == nil || *recurrenceAlert.PreviousAlertID != created.AlertID {
		t.Errorf("recurrence previous alert = %v, want %q",
			recurrenceAlert.PreviousAlertID, created.AlertID)
	}
	recurrenceCase := loadCaseForAlert(t, db, result.outcome.AlertID)
	if recurrenceCase.PreviousCaseID == nil || *recurrenceCase.PreviousCaseID != opened.ID {
		t.Errorf("recurrence previous case = %v, want %q", recurrenceCase.PreviousCaseID, opened.ID)
	}
}

func expectCheckViolation(t *testing.T, err error) {
	t.Helper()
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) {
		t.Fatalf("error = %v, want a PostgreSQL check violation", err)
	}
	if pgError.Code != "23514" {
		t.Fatalf("SQLSTATE = %q (%s), want 23514", pgError.Code, pgError.Message)
	}
}

func TestCaseCloseSchemaChecks(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, _, opened := openAlertCase(t, service, db, "brute-force", "Brute force")

	tests := []struct {
		name      string
		statement string
		arguments []any
	}{
		{"unknown closure reason", "UPDATE cases SET closure_reason = 'MAYBE' WHERE id = ?", []any{opened.ID}},
		{"closed without close fields", "UPDATE cases SET status = 'CLOSED' WHERE id = ?", []any{opened.ID}},
		{"unknown disposition outcome", "UPDATE case_alerts SET outcome = 'BENIGN' WHERE case_id = ?", []any{opened.ID}},
		{"unknown disposition reason", "UPDATE case_alerts SET closure_reason = 'MAYBE' WHERE case_id = ?", []any{opened.ID}},
		{"empty conclusion", "UPDATE cases SET conclusion = '' WHERE id = ?", []any{opened.ID}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := db.Transaction(func(tx *gorm.DB) error {
				return tx.Exec(test.statement, test.arguments...).Error
			})
			expectCheckViolation(t, err)
		})
	}

	open := loadCaseCloseState(t, db, opened.ID)
	if open.Status != StatusOpen || open.Outcome != nil ||
		open.ClosureReason != nil || open.Conclusion != nil {
		t.Errorf("open case = %q outcome %v reason %v conclusion %v, want it open and unset",
			open.Status, open.Outcome, open.ClosureReason, open.Conclusion)
	}

	closed, err := service.Close(context.Background(), testActor(analyst), opened.ID,
		newCloseRequest(opened.Version))
	if err != nil {
		t.Fatalf("Close with every field set: %v", err)
	}
	if closed.Status != StatusClosed || closed.Outcome == nil || *closed.Outcome != OutcomeAccepted ||
		closed.ClosureReason == nil || *closed.ClosureReason != ClosureReasonOther ||
		closed.ClosedAt == nil {
		t.Errorf("closed case = %q outcome %v reason %v closed at %v, want every field set",
			closed.Status, closed.Outcome, closed.ClosureReason, closed.ClosedAt)
	}
}

const uppercaseCaseID = "019ac000-0000-7000-8000-00000000000a"

const uppercaseAlertID = "019ac000-0000-7000-8000-00000000000b"

func insertCaseWithID(t *testing.T, db *gorm.DB, caseID, title string) caseRow {
	t.Helper()
	stored := insertCase(t, db, caseFixture{Title: title})
	if err := db.Exec("UPDATE cases SET id = ? WHERE id = ?", caseID, stored.ID).Error; err != nil {
		t.Fatalf("set case %q id: %v", title, err)
	}
	stored.ID = caseID
	return stored
}

func TestCloseAcceptsUppercaseDispositionID(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	_, _, opened := openAlertCase(t, service, db, "brute-force", "Brute force")
	alertB := insertAlertRecord(t, db, alertFixture{DetectionID: "brute-force", Summary: "Second alert"})
	if err := db.Exec("UPDATE alerts SET id = ? WHERE id = ?", uppercaseAlertID, alertB).Error; err != nil {
		t.Fatalf("set alert id: %v", err)
	}
	linkCaseAlert(t, db, opened.ID, uppercaseAlertID)

	_, err := service.Close(context.Background(), testActor(analyst), opened.ID, CloseRequest{
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonOther,
		Conclusion:    "Uppercase disposition.",
		AlertDispositions: []AlertDisposition{{
			AlertID:       strings.ToUpper(uppercaseAlertID),
			Outcome:       OutcomeAccepted,
			ClosureReason: ClosureReasonFalsePositive,
		}},
		Version: opened.Version,
	})
	if err != nil {
		t.Fatalf("Close with an uppercase disposition id: %v", err)
	}
	disposition := loadCaseAlertDisposition(t, db, opened.ID, uppercaseAlertID)
	if disposition.Outcome == nil || *disposition.Outcome != OutcomeAccepted ||
		disposition.ClosureReason == nil || *disposition.ClosureReason != ClosureReasonFalsePositive {
		t.Errorf("alert B disposition = %v/%v, want ACCEPTED/FALSE_POSITIVE",
			disposition.Outcome, disposition.ClosureReason)
	}
}

func TestCloseAcceptsUppercaseCaseID(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCaseWithID(t, db, uppercaseCaseID, "Uppercase close")

	detail, err := service.Close(
		context.Background(), testActor(analyst), strings.ToUpper(stored.ID), newCloseRequest(stored.Version),
	)
	if err != nil {
		t.Fatalf("Close with an upper-case case id: %v", err)
	}
	if detail.Status != StatusClosed {
		t.Errorf("status = %q, want CLOSED", detail.Status)
	}
	if audits := closeAudits(t, db, stored.ID); len(audits) != 1 {
		t.Fatalf("case.closed audits under the canonical id = %d, want 1", len(audits))
	}
	for _, event := range outboxEventsOfType(t, db, outbox.TypeCaseClosed) {
		if event.SubjectID != stored.ID {
			t.Errorf("case.closed outbox subject = %q, want %q", event.SubjectID, stored.ID)
		}
	}
}

func TestBulkCloseRejectsSameIDInTwoCases(t *testing.T) {
	service, db := newTestService(t, 50)
	stored := insertCaseWithID(t, db, uppercaseCaseID, "Same id twice")

	_, err := service.BulkClose(context.Background(), testActor(unknownCaseID), BulkCloseRequest{
		Cases: []BulkCloseCase{
			{ID: stored.ID, Version: stored.Version},
			{ID: strings.ToUpper(stored.ID), Version: stored.Version},
		},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonOther,
		Conclusion:    "Bulk close.",
	})
	expectValidationError(t, err, "cases")
	after := loadCaseCloseState(t, db, stored.ID)
	if after.Status != StatusOpen {
		t.Errorf("case status = %q, want OPEN", after.Status)
	}
	expectNoCloseWrites(t, db)
}

func TestBulkCloseEchoesCanonicalID(t *testing.T) {
	service, db := newTestService(t, 50)
	analyst := createUser(t, db, "analyst@example.com", "ANALYST")
	stored := insertCaseWithID(t, db, uppercaseCaseID, "Canonical echo")

	results, err := service.BulkClose(context.Background(), testActor(analyst), BulkCloseRequest{
		Cases:         []BulkCloseCase{{ID: strings.ToUpper(stored.ID), Version: stored.Version}},
		Outcome:       OutcomeAccepted,
		ClosureReason: ClosureReasonOther,
		Conclusion:    "Bulk close.",
	})
	if err != nil {
		t.Fatalf("BulkClose: %v", err)
	}
	if len(results) != 1 || results[0].Status != BulkStatusClosed {
		t.Fatalf("results = %+v, want one CLOSED result", results)
	}
	if results[0].CaseID != stored.ID {
		t.Errorf("result case id = %q, want the canonical %q", results[0].CaseID, stored.ID)
	}
}

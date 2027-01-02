package alerts

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"gorm.io/gorm"
)

func testEventSubject(eventTime time.Time, hostname, sessionID string, unmapped map[string]any) ocsf.Event {
	event := ocsf.NewAuthentication(eventTime, ocsf.ActivityLogon)
	auth, _ := event.AsAuthentication()
	auth.User.Name = "alice"
	auth.DstEndpoint.Hostname = hostname
	auth.StatusID = ocsf.StatusFailure
	if sessionID != "" {
		auth.Actor.Session.UID = sessionID
		auth.Session.UID = sessionID
	}
	auth.Unmapped = unmapped
	return event
}

func TestRedact(t *testing.T) {
	event := testEventSubject(time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC), "web01", "sess-abc", map[string]any{
		"session_token":         "abc",
		"apiKey":                "key",
		"api-key":               "hyphen",
		"private-key":           "pem",
		"X-Api-Key":             "mixed",
		"headers.authorization": "Bearer abc",
		"password":              "pw",
		"user":                  "alice",
		"host":                  "web01",
		"hostname":              "web01.example",
	})
	auth, _ := event.AsAuthentication()
	original := maps.Clone(auth.Unmapped)

	redacted := Redact(event)
	redactedAuth, ok := redacted.AsAuthentication()
	if !ok {
		t.Fatal("Redact returned a non-Authentication event")
	}

	for _, key := range []string{
		"session_token", "apiKey", "api-key", "private-key", "X-Api-Key",
		"headers.authorization", "password",
	} {
		if got := redactedAuth.Unmapped[key]; got != redactedValue {
			t.Errorf("unmapped[%q] = %v, want %q", key, got, redactedValue)
		}
	}
	for _, key := range []string{"user", "host", "hostname"} {
		if got := redactedAuth.Unmapped[key]; got != auth.Unmapped[key] {
			t.Errorf("unmapped[%q] = %v, want %v kept", key, got, auth.Unmapped[key])
		}
	}
	if redactedAuth.DstEndpoint.Hostname != "web01" {
		t.Errorf("dst endpoint hostname = %q, want web01", redactedAuth.DstEndpoint.Hostname)
	}
	if redactedAuth.Actor.Session.UID != redactedValue || redactedAuth.Session.UID != redactedValue {
		t.Errorf("session ids = %q/%q, want both %q",
			redactedAuth.Actor.Session.UID, redactedAuth.Session.UID, redactedValue)
	}
	if auth.Actor.Session.UID != "sess-abc" || auth.Session.UID != "sess-abc" {
		t.Errorf("Redact changed the input session ids to %q/%q", auth.Actor.Session.UID, auth.Session.UID)
	}
	if !maps.Equal(auth.Unmapped, original) {
		t.Error("Redact changed the input event's unmapped map")
	}
	redactedAuth.Unmapped["user"] = "bob"
	if auth.Unmapped["user"] != "alice" {
		t.Error("Redact returned the input map, want a copy")
	}
}

func TestRedactOCSFJSON(t *testing.T) {
	event := testEventSubject(time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC), "bastion-01", "sess-abc", map[string]any{
		"api_key": "secret123",
		"host":    "web01",
	})
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	redactedBytes, err := RedactOCSFJSON(encoded)
	if err != nil {
		t.Fatalf("RedactOCSFJSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(redactedBytes, &decoded); err != nil {
		t.Fatalf("decode redacted JSON: %v; raw = %s", err, redactedBytes)
	}
	unmapped, ok := decoded["unmapped"].(map[string]any)
	if !ok {
		t.Fatalf("unmapped = %#v, want an object", decoded["unmapped"])
	}
	if unmapped["api_key"] != redactedValue {
		t.Errorf("unmapped.api_key = %v, want %q", unmapped["api_key"], redactedValue)
	}
	if unmapped["host"] != "web01" {
		t.Errorf("unmapped.host = %v, want web01", unmapped["host"])
	}
	if strings.Contains(string(redactedBytes), "secret123") || strings.Contains(string(redactedBytes), "sess-abc") {
		t.Errorf("redacted JSON still contains a secret: %s", redactedBytes)
	}
	if decoded["dst_endpoint"].(map[string]any)["hostname"] != "bastion-01" {
		t.Errorf("dst_endpoint.hostname changed: %s", redactedBytes)
	}
}

func TestRedactDetails(t *testing.T) {
	details := map[string]string{
		"apiKey":                "key",
		"api-key":               "hyphen",
		"private-key":           "pem",
		"X-Api-Key":             "mixed",
		"headers.authorization": "Bearer abc",
		"session_token":         "abc",
		"password":              "pw",
		"user":                  "alice",
		"host":                  "web01",
		"hostname":              "web01.example",
	}
	original := maps.Clone(details)

	redacted := RedactDetails(details)

	for _, key := range []string{
		"apiKey", "api-key", "private-key", "X-Api-Key",
		"headers.authorization", "session_token", "password",
	} {
		if got := redacted[key]; got != redactedValue {
			t.Errorf("details[%q] = %q, want %q", key, got, redactedValue)
		}
	}
	for _, key := range []string{"user", "host", "hostname"} {
		if got := redacted[key]; got != details[key] {
			t.Errorf("details[%q] = %q, want %q kept", key, got, details[key])
		}
	}
	if !maps.Equal(details, original) {
		t.Error("RedactDetails changed the input map")
	}
	if got := RedactDetails(nil); got != nil {
		t.Errorf("RedactDetails(nil) = %v, want nil", got)
	}
}

func TestRedactIdentity(t *testing.T) {
	userName := "alice"
	sessionToken := "s3cr3t"
	identity := map[string]*string{
		"user.name":                &userName,
		"host.name":                nil,
		"additional.session_token": &sessionToken,
		"network.session_id":       nil,
	}

	redacted := RedactIdentity(identity)

	if redacted["user.name"] == nil || *redacted["user.name"] != "alice" {
		t.Errorf("user.name = %v, want alice", redacted["user.name"])
	}
	if redacted["host.name"] != nil {
		t.Errorf("host.name = %v, want nil", redacted["host.name"])
	}
	if redacted["additional.session_token"] == nil || *redacted["additional.session_token"] != redactedValue {
		t.Errorf("additional.session_token = %v, want %q", redacted["additional.session_token"], redactedValue)
	}
	if redacted["network.session_id"] != nil {
		t.Errorf("network.session_id = %v, want nil preserved", redacted["network.session_id"])
	}
	if *identity["additional.session_token"] != "s3cr3t" {
		t.Error("RedactIdentity mutated the input map")
	}
	if got := RedactIdentity(nil); got != nil {
		t.Errorf("RedactIdentity(nil) = %v, want nil", got)
	}
}

func TestListAlerts(t *testing.T) {
	db := databasetest.New(t)
	seed := seedListAlerts(t, db)
	reader := &Reader{Database: db}
	base := testEventTime

	t.Run("default order pages to the end", func(t *testing.T) {
		first, err := reader.List(context.Background(), "", ListFilter{Limit: intPointer(2)})
		if err != nil {
			t.Fatalf("List first page: %v", err)
		}
		if got := summaryIDs(first); !slices.Equal(got, []string{seed.One, seed.Two}) {
			t.Fatalf("first page = %v, want %v", got, []string{seed.One, seed.Two})
		}
		if first.Limit != 2 {
			t.Errorf("limit = %d, want 2", first.Limit)
		}
		if first.NextCursor == nil {
			t.Fatal("first page has no next cursor")
		}

		withCase := first.Items[1]
		if withCase.Case == nil || withCase.Case.ID != seed.TwoCase.ID || withCase.Case.CaseNumber != seed.TwoCase.CaseNumber {
			t.Errorf("case = %+v, want %q number %d", withCase.Case, seed.TwoCase.ID, seed.TwoCase.CaseNumber)
		}
		if withCase.Outcome == nil || *withCase.Outcome != "MALICIOUS" {
			t.Errorf("outcome = %v, want MALICIOUS", withCase.Outcome)
		}
		if withCase.ClosureReason == nil || *withCase.ClosureReason != "CONFIRMED_THREAT" {
			t.Errorf("closure reason = %v, want CONFIRMED_THREAT", withCase.ClosureReason)
		}
		withoutCase := first.Items[0]
		if withoutCase.Case != nil || withoutCase.Outcome != nil || withoutCase.ClosureReason != nil {
			t.Errorf("case/outcome/closure = %v/%v/%v, want all nil",
				withoutCase.Case, withoutCase.Outcome, withoutCase.ClosureReason)
		}
		if withoutCase.LastEventAt.Location() != time.UTC {
			t.Errorf("last event location = %v, want UTC", withoutCase.LastEventAt.Location())
		}

		second, err := reader.List(context.Background(), "", ListFilter{Limit: intPointer(2), Cursor: *first.NextCursor})
		if err != nil {
			t.Fatalf("List second page: %v", err)
		}
		if got := summaryIDs(second); !slices.Equal(got, []string{seed.Three, seed.Four}) {
			t.Errorf("second page = %v, want %v", got, []string{seed.Three, seed.Four})
		}
		if second.NextCursor == nil {
			t.Fatal("second page has no next cursor")
		}

		third, err := reader.List(context.Background(), "", ListFilter{Limit: intPointer(2), Cursor: *second.NextCursor})
		if err != nil {
			t.Fatalf("List third page: %v", err)
		}
		if got := summaryIDs(third); !slices.Equal(got, []string{seed.Five, seed.Six}) {
			t.Errorf("third page = %v, want %v", got, []string{seed.Five, seed.Six})
		}
		if third.NextCursor != nil {
			t.Errorf("next cursor = %q, want nil after the last alert", *third.NextCursor)
		}
	})

	t.Run("created at ascending", func(t *testing.T) {
		got := listAlertIDs(t, reader, ListFilter{Sort: sortCreatedAtAsc, Limit: intPointer(paging.MaxLimit)})
		want := []string{seed.Six, seed.Five, seed.Four, seed.Three, seed.Two, seed.One}
		if !slices.Equal(got, want) {
			t.Errorf("created at order = %v, want %v", got, want)
		}
	})

	t.Run("filters", func(t *testing.T) {
		tests := []struct {
			name   string
			filter ListFilter
			want   []string
		}{
			{"status open", ListFilter{Statuses: []string{"OPEN"}}, []string{seed.One, seed.Two, seed.Four, seed.Six}},
			{"status closed", ListFilter{Statuses: []string{"CLOSED"}}, []string{seed.Three, seed.Five}},
			{"severity high", ListFilter{Severities: []string{"HIGH"}}, []string{seed.One, seed.Five, seed.Six}},
			{"severity low", ListFilter{Severities: []string{"LOW"}}, []string{seed.Two, seed.Four}},
			{"detection a", ListFilter{DetectionIDs: []string{"detection-a"}}, []string{seed.One, seed.Three, seed.Five}},
			{"detection b", ListFilter{DetectionIDs: []string{"detection-b"}}, []string{seed.Two, seed.Four, seed.Six}},
			{"outcome malicious", ListFilter{Outcomes: []string{"MALICIOUS"}}, []string{seed.Two}},
			{"outcome accepted", ListFilter{Outcomes: []string{"ACCEPTED"}}, []string{seed.Three}},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				if got := listAlertIDs(t, reader, test.filter); !slices.Equal(got, test.want) {
					t.Errorf("ids = %v, want %v", got, test.want)
				}
			})
		}
	})

	t.Run("query", func(t *testing.T) {
		tests := []struct {
			name  string
			query string
			want  []string
		}{
			{"case-insensitive prefix", "BRUTE", []string{seed.One, seed.Two}},
			{"literal percent", "100%", []string{seed.Four}},
			{"case number", strconv.FormatInt(seed.TwoCase.CaseNumber, 10), []string{seed.Two}},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				got := listAlertIDs(t, reader, ListFilter{Query: test.query})
				if !slices.Equal(got, test.want) {
					t.Errorf("ids = %v, want %v", got, test.want)
				}
			})
		}
	})

	t.Run("time ranges", func(t *testing.T) {
		tests := []struct {
			name   string
			filter ListFilter
			want   []string
		}{
			{
				"last event range",
				ListFilter{From: timePointer(base), To: timePointer(base.Add(2 * time.Hour))},
				[]string{seed.Three, seed.Four},
			},
			{
				"last event from",
				ListFilter{From: timePointer(base)},
				[]string{seed.One, seed.Two, seed.Three, seed.Four},
			},
			{
				"last event before",
				ListFilter{To: timePointer(base.Add(2 * time.Hour))},
				[]string{seed.Three, seed.Four, seed.Five, seed.Six},
			},
			{
				"first event from",
				ListFilter{From: timePointer(base), TimeField: timeFieldFirstEventAt},
				[]string{seed.One, seed.Two},
			},
			{
				"created from",
				ListFilter{From: timePointer(base.Add(3 * time.Hour)), TimeField: timeFieldCreatedAt},
				[]string{seed.One, seed.Two, seed.Three},
			},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				if got := listAlertIDs(t, reader, test.filter); !slices.Equal(got, test.want) {
					t.Errorf("ids = %v, want %v", got, test.want)
				}
			})
		}
	})

	t.Run("relative expressions keep the cursor", func(t *testing.T) {
		from := base.Add(time.Hour)
		to := base.Add(4 * time.Hour)
		filter := ListFilter{
			FromExpression: "now-24h", ToExpression: "now",
			From: &from, To: &to, Limit: intPointer(1),
		}
		first, err := reader.List(context.Background(), "", filter)
		if err != nil {
			t.Fatalf("List first page: %v", err)
		}
		if got := summaryIDs(first); !slices.Equal(got, []string{seed.One}) {
			t.Fatalf("first page = %v, want %v", got, []string{seed.One})
		}
		if first.NextCursor == nil {
			t.Fatal("first page has no next cursor")
		}

		// The next request resolves the same expressions a second later.
		filter.From = timePointer(from.Add(time.Second))
		filter.To = timePointer(to.Add(time.Second))
		filter.Cursor = *first.NextCursor
		second, err := reader.List(context.Background(), "", filter)
		if err != nil {
			t.Fatalf("List second page of a relative range: %v", err)
		}
		if got := summaryIDs(second); !slices.Equal(got, []string{seed.Two}) {
			t.Errorf("second page = %v, want %v", got, []string{seed.Two})
		}
	})

	t.Run("cursor from other filters", func(t *testing.T) {
		first, err := reader.List(context.Background(), "", ListFilter{
			Severities: []string{"HIGH"}, Limit: intPointer(1),
		})
		if err != nil {
			t.Fatalf("List first page: %v", err)
		}
		if first.NextCursor == nil {
			t.Fatal("first page has no next cursor")
		}
		_, err = reader.List(context.Background(), "", ListFilter{
			Severities: []string{"LOW"}, Limit: intPointer(1), Cursor: *first.NextCursor,
		})
		if !errors.Is(err, paging.ErrInvalidCursor) {
			t.Fatalf("reused cursor error = %v, want ErrInvalidCursor", err)
		}
	})
}

func TestListAlertsValidation(t *testing.T) {
	reader := &Reader{Database: databasetest.New(t)}
	detections := make([]string, paging.MaxFilterValues+1)
	for index := range detections {
		detections[index] = fmt.Sprintf("detection-%d", index)
	}
	from := testEventTime
	to := testEventTime.Add(-time.Hour)

	tests := []struct {
		name      string
		filter    ListFilter
		parameter string
	}{
		{"status outside the allowlist", ListFilter{Statuses: []string{"FOO"}}, "status"},
		{"too many detections", ListFilter{DetectionIDs: detections}, "detection"},
		{"repeated severity", ListFilter{Severities: []string{"HIGH", "HIGH"}}, "severity"},
		{"closed time field", ListFilter{TimeField: "closedAt"}, "timeField"},
		{"sort outside the allowlist", ListFilter{Sort: "title"}, "sort"},
		{"limit below one", ListFilter{Limit: intPointer(0)}, "limit"},
		{"limit above the maximum", ListFilter{Limit: intPointer(paging.MaxLimit + 1)}, "limit"},
		{"from after to", ListFilter{From: &from, To: &to}, "from"},
		{"NUL query", ListFilter{Query: "a\x00b"}, "q"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := reader.List(context.Background(), "", test.filter)
			expectPagingValidation(t, err, test.parameter)
		})
	}
}

func TestGetAlert(t *testing.T) {
	db := databasetest.New(t)
	reader := &Reader{Database: db}
	userName := "alice"
	sessionToken := "s3cr3t"
	subject := testEventSubject(testEventTime, "web01", "sess-abc", map[string]any{
		"api-key":               "key",
		"X-Api-Key":             "mixed",
		"headers.authorization": "Bearer abc",
		"user":                  "alice",
	})
	alertID := insertReadAlert(t, db, readAlertFixture{
		DetectionID:  "detection-a",
		Summary:      "Detailed alert",
		Severity:     "HIGH",
		Status:       "OPEN",
		FirstEventAt: testEventTime,
		LastEventAt:  testEventTime.Add(time.Hour),
		CreatedAt:    testEventTime.Add(-time.Hour),
		Subject:      subject,
		Details:      map[string]string{"apiKey": "key", "host": "web01"},
		Identity: map[string]*string{
			"user.name":                &userName,
			"host.name":                nil,
			"additional.session_token": &sessionToken,
		},
		Coalescing: true,
	})
	caseReference := insertReadCase(t, db, alertID, "detection-a", "MALICIOUS", "CONFIRMED_THREAT")
	firstRun := insertRun(t, db, "detection-a")
	secondRun, err := insertRunRow(db, "detection-a", "", testEventTime.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("insert second detection run: %v", err)
	}
	insertReadOccurrence(t, db, alertID, firstRun,
		testEventTime, testEventTime.Add(time.Minute), testEventTime.Add(2*time.Minute))
	insertReadOccurrence(t, db, alertID, secondRun,
		testEventTime.Add(time.Hour), testEventTime.Add(2*time.Hour), testEventTime.Add(3*time.Hour))

	t.Run("detail fields", func(t *testing.T) {
		detail, err := reader.Get(context.Background(), "", alertID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if detail.ID != alertID || detail.Title != "Detailed alert" ||
			detail.Severity != "HIGH" || detail.Status != "OPEN" {
			t.Errorf("summary = %q/%q/%q/%q, want the seeded alert",
				detail.ID, detail.Title, detail.Severity, detail.Status)
		}
		if detail.DetectionID != "detection-a" || detail.DetectionVersion != "2026.11.14" {
			t.Errorf("detection = %q/%q, want detection-a/2026.11.14", detail.DetectionID, detail.DetectionVersion)
		}
		if detail.EvidenceCount != 1 || detail.OccurrenceCount != 1 {
			t.Errorf("counts = %d/%d, want 1/1", detail.EvidenceCount, detail.OccurrenceCount)
		}
		if !detail.FirstEventAt.Equal(testEventTime) || detail.FirstEventAt.Location() != time.UTC {
			t.Errorf("first event = %v, want %v in UTC", detail.FirstEventAt, testEventTime)
		}
		if !detail.LastEventAt.Equal(testEventTime.Add(time.Hour)) {
			t.Errorf("last event = %v, want %v", detail.LastEventAt, testEventTime.Add(time.Hour))
		}
		if detail.Case == nil || detail.Case.ID != caseReference.ID || detail.Case.CaseNumber != caseReference.CaseNumber {
			t.Errorf("case = %+v, want %q number %d", detail.Case, caseReference.ID, caseReference.CaseNumber)
		}
		if detail.Outcome == nil || *detail.Outcome != "MALICIOUS" {
			t.Errorf("outcome = %v, want MALICIOUS", detail.Outcome)
		}
		if detail.ClosureReason == nil || *detail.ClosureReason != "CONFIRMED_THREAT" {
			t.Errorf("closure reason = %v, want CONFIRMED_THREAT", detail.ClosureReason)
		}
		if detail.AlertIdentityHash == "" || detail.IdentitySchemaVersion != 1 || !detail.Coalescing {
			t.Errorf("identity hash/version/coalescing = %q/%d/%t",
				detail.AlertIdentityHash, detail.IdentitySchemaVersion, detail.Coalescing)
		}
		redactedToken := redactedValue
		wantIdentity := map[string]*string{
			"user.name":                &userName,
			"host.name":                nil,
			"additional.session_token": &redactedToken,
		}
		if !reflect.DeepEqual(detail.Identity, wantIdentity) {
			t.Errorf("identity = %v, want %v", detail.Identity, wantIdentity)
		}
		detailAuth, ok := detail.Subject.AsAuthentication()
		if !ok {
			t.Fatal("subject is not an OCSF Authentication event")
		}
		if detailAuth.DstEndpoint.Hostname != "web01" {
			t.Errorf("subject hostname = %q, want web01", detailAuth.DstEndpoint.Hostname)
		}
		if detailAuth.Actor.Session.UID != redactedValue || detailAuth.Session.UID != redactedValue {
			t.Errorf("subject session ids = %q/%q, want both %q",
				detailAuth.Actor.Session.UID, detailAuth.Session.UID, redactedValue)
		}
		for _, key := range []string{"api-key", "X-Api-Key", "headers.authorization"} {
			if got := detailAuth.Unmapped[key]; got != redactedValue {
				t.Errorf("subject unmapped[%q] = %v, want %q", key, got, redactedValue)
			}
		}
		if detailAuth.Unmapped["user"] != "alice" {
			t.Errorf("subject unmapped[user] = %v, want alice", detailAuth.Unmapped["user"])
		}
		if detail.Details["apiKey"] != redactedValue || detail.Details["host"] != "web01" {
			t.Errorf("details = %v, want apiKey redacted and host kept", detail.Details)
		}
		if detail.LastDetectionRunID == nil || *detail.LastDetectionRunID != secondRun {
			t.Errorf("last detection run = %v, want %q", detail.LastDetectionRunID, secondRun)
		}
		if detail.LinkedAlertIDs == nil || len(detail.LinkedAlertIDs) != 0 {
			t.Errorf("linked alerts = %v, want an empty list", detail.LinkedAlertIDs)
		}
		if !detail.CreatedAt.Equal(testEventTime.Add(-time.Hour)) {
			t.Errorf("created at = %v, want %v", detail.CreatedAt, testEventTime.Add(-time.Hour))
		}
		if detail.UpdatedAt.IsZero() {
			t.Error("updated at is zero, want the database time")
		}

		stored := loadAlert(t, db, alertID)
		storedAuth, ok := stored.Subject.AsAuthentication()
		if !ok {
			t.Fatal("stored subject is not an OCSF Authentication event")
		}
		if storedAuth.Unmapped["api-key"] != "key" {
			t.Errorf("stored subject api-key = %v, want the secret unchanged", storedAuth.Unmapped["api-key"])
		}
		if stored.Details["apiKey"] != "key" {
			t.Errorf("stored details apiKey = %q, want the secret unchanged", stored.Details["apiKey"])
		}
	})

	t.Run("split links both ways", func(t *testing.T) {
		runID := insertRun(t, db, testDetectionID)
		service := &Service{}
		policy := Policy{Mode: ModeMerge, CoalesceWindow: 15 * time.Minute, MaxAlertSpan: 24 * time.Hour}
		first := applyProposal(t, db, service, policy, newProposal(runID, testEventTime))
		second := applyProposal(t, db, service, policy, newProposal(runID, testEventTime.Add(2*time.Hour)))
		if second.Action != ActionCreated {
			t.Fatalf("second action = %q, want CREATED after the split", second.Action)
		}

		firstDetail, err := reader.Get(context.Background(), "", first.AlertID)
		if err != nil {
			t.Fatalf("Get first alert: %v", err)
		}
		secondDetail, err := reader.Get(context.Background(), "", second.AlertID)
		if err != nil {
			t.Fatalf("Get second alert: %v", err)
		}
		if !slices.Equal(firstDetail.LinkedAlertIDs, []string{second.AlertID}) {
			t.Errorf("first links = %v, want %q", firstDetail.LinkedAlertIDs, second.AlertID)
		}
		if !slices.Equal(secondDetail.LinkedAlertIDs, []string{first.AlertID}) {
			t.Errorf("second links = %v, want %q", secondDetail.LinkedAlertIDs, first.AlertID)
		}
	})

	t.Run("unknown ids", func(t *testing.T) {
		for _, id := range []string{"not-a-uuid", "00000000-0000-0000-0000-000000000000"} {
			if _, err := reader.Get(context.Background(), "", id); !errors.Is(err, ErrAlertNotFound) {
				t.Errorf("Get(%q) error = %v, want ErrAlertNotFound", id, err)
			}
		}
	})
}

func TestAlertOccurrences(t *testing.T) {
	db := databasetest.New(t)
	reader := &Reader{Database: db}
	firstRun := insertRun(t, db, testDetectionID)
	secondRun, err := insertRunRow(db, testDetectionID, "", testEventTime.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("insert second detection run: %v", err)
	}
	service := &Service{}
	policy := mergePolicy()

	created := applyProposal(t, db, service, policy, newProposal(firstRun, testEventTime))
	merged := applyProposal(t, db, service, policy, newProposal(secondRun, testEventTime.Add(5*time.Minute)))
	if merged.Action != ActionMerged {
		t.Fatalf("second action = %q, want MERGED", merged.Action)
	}
	for _, update := range []struct {
		runID    string
		observed time.Time
	}{
		{firstRun, testEventTime.Add(10 * time.Minute)},
		{secondRun, testEventTime.Add(20 * time.Minute)},
	} {
		if err := db.Exec(
			"UPDATE alert_occurrences SET observed_at = ? WHERE alert_id = ? AND detection_run_id = ?",
			update.observed, created.AlertID, update.runID,
		).Error; err != nil {
			t.Fatalf("pin occurrence time: %v", err)
		}
	}

	page, err := reader.Occurrences(context.Background(), "", created.AlertID, nil, "")
	if err != nil {
		t.Fatalf("Occurrences: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("occurrences = %d, want 2", len(page.Items))
	}
	if page.Items[0].DetectionRunID != firstRun || page.Items[1].DetectionRunID != secondRun {
		t.Errorf("runs = %q/%q, want %q/%q",
			page.Items[0].DetectionRunID, page.Items[1].DetectionRunID, firstRun, secondRun)
	}
	if page.Items[0].NewEvidenceCount != 1 {
		t.Errorf("new evidence = %d, want 1", page.Items[0].NewEvidenceCount)
	}
	if !page.Items[0].ObservedAt.Equal(testEventTime.Add(10*time.Minute)) ||
		page.Items[0].ObservedAt.Location() != time.UTC {
		t.Errorf("observed at = %v, want %v in UTC", page.Items[0].ObservedAt, testEventTime.Add(10*time.Minute))
	}

	firstPage, err := reader.Occurrences(context.Background(), "", created.AlertID, intPointer(1), "")
	if err != nil {
		t.Fatalf("Occurrences first page: %v", err)
	}
	if len(firstPage.Items) != 1 || firstPage.NextCursor == nil {
		t.Fatalf("first page = %d items, cursor %v, want one item and a cursor",
			len(firstPage.Items), firstPage.NextCursor)
	}
	secondPage, err := reader.Occurrences(context.Background(), "", created.AlertID, intPointer(1), *firstPage.NextCursor)
	if err != nil {
		t.Fatalf("Occurrences second page: %v", err)
	}
	if len(secondPage.Items) != 1 || secondPage.NextCursor != nil {
		t.Fatalf("second page = %d items, cursor %v, want one item and no cursor",
			len(secondPage.Items), secondPage.NextCursor)
	}
	if secondPage.Items[0].DetectionRunID != secondRun {
		t.Errorf("second page run = %q, want %q", secondPage.Items[0].DetectionRunID, secondRun)
	}

	otherAlertID := insertReadAlert(t, db, readAlertFixture{
		Summary:      "Other occurrence alert",
		FirstEventAt: testEventTime,
		LastEventAt:  testEventTime,
	})
	if _, err := reader.Occurrences(context.Background(), "", otherAlertID, nil, *firstPage.NextCursor); !errors.Is(err, paging.ErrInvalidCursor) {
		t.Errorf("cursor from another alert error = %v, want ErrInvalidCursor", err)
	}
	for _, id := range []string{"not-a-uuid", "00000000-0000-0000-0000-000000000000"} {
		if _, err := reader.Occurrences(context.Background(), "", id, nil, ""); !errors.Is(err, ErrAlertNotFound) {
			t.Errorf("Occurrences(%q) error = %v, want ErrAlertNotFound", id, err)
		}
	}
}

func TestAlertEvidence(t *testing.T) {
	db := databasetest.New(t)
	reader := &Reader{Database: db}
	alertID := insertReadAlert(t, db, readAlertFixture{
		Summary:      "Evidence alert",
		FirstEventAt: testEventTime,
		LastEventAt:  testEventTime.Add(time.Hour),
	})
	missingKey := dataset.SourceKey{FetcherInstanceID: "fetcher-1", Index: "auth-*", DocumentID: "doc-missing"}
	cachedKey := dataset.SourceKey{FetcherInstanceID: "fetcher-2", Index: "auth-*", DocumentID: "doc-cached"}
	cachedTime := testEventTime.Add(time.Hour)
	insertReadEvidence(t, db, alertID, missingKey, testEventTime, testEventTime.Add(time.Minute))
	insertReadEvidence(t, db, alertID, cachedKey, cachedTime, cachedTime.Add(time.Minute))
	cachedEvent := testEventSubject(cachedTime, "web01", "sess-abc", map[string]any{
		"api-key":               "key",
		"X-Api-Key":             "mixed",
		"headers.authorization": "Bearer abc",
		"user":                  "alice",
	})
	store := dataset.NewPostgresStore(db)
	storeContext := context.Background()
	if err := db.Transaction(func(transaction *gorm.DB) error {
		return store.RegisterDataset(storeContext, transaction, dataset.Dataset{
			Name:            "auth",
			PipelineID:      "read-pipeline",
			Retention:       365 * 24 * time.Hour,
			AllowedLateness: 0,
		})
	}); err != nil {
		t.Fatalf("register dataset: %v", err)
	}
	if err := db.Transaction(func(transaction *gorm.DB) error {
		return store.WriteBatch(storeContext, transaction, "auth", dataset.Batch{
			RunID: "read-run",
			Records: []dataset.Record{{
				Key:       cachedKey,
				EventTime: cachedTime,
				Event:     cachedEvent,
				RunID:     "read-run",
			}},
			FetchWatermark: cachedTime,
		})
	}); err != nil {
		t.Fatalf("write dataset event: %v", err)
	}

	page, err := reader.Evidence(context.Background(), "", alertID, nil, "")
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("evidence = %d, want 2", len(page.Items))
	}
	expired := page.Items[0]
	if got, want := expired.ID, "ev_"+hex.EncodeToString(missingKey.Hash()); got != want {
		t.Errorf("expired id = %q, want %q", got, want)
	}
	if expired.SourceID != "doc-missing" || expired.FetcherInstanceID != "fetcher-1" || expired.SourceIndex != "auth-*" {
		t.Errorf("expired source = %q/%q/%q, want doc-missing/fetcher-1/auth-*",
			expired.SourceID, expired.FetcherInstanceID, expired.SourceIndex)
	}
	if !expired.EventTime.Equal(testEventTime) || expired.EventTime.Location() != time.UTC {
		t.Errorf("expired event time = %v, want %v in UTC", expired.EventTime, testEventTime)
	}
	if expired.Dataset != nil || expired.OCSF != nil {
		t.Errorf("expired dataset/ocsf = %v/%v, want both nil", expired.Dataset, expired.OCSF)
	}

	cached := page.Items[1]
	if got, want := cached.ID, "ev_"+hex.EncodeToString(cachedKey.Hash()); got != want {
		t.Errorf("cached id = %q, want %q", got, want)
	}
	if cached.Dataset == nil || *cached.Dataset != "auth" {
		t.Errorf("cached dataset = %v, want auth", cached.Dataset)
	}
	if cached.OCSF == nil {
		t.Fatal("cached ocsf = nil, want the dataset event")
	}
	cachedAuth, ok := cached.OCSF.AsAuthentication()
	if !ok {
		t.Fatal("cached event is not an OCSF Authentication event")
	}
	if cachedAuth.DstEndpoint.Hostname != "web01" {
		t.Errorf("cached hostname = %q, want web01", cachedAuth.DstEndpoint.Hostname)
	}
	if cachedAuth.Actor.Session.UID != redactedValue || cachedAuth.Session.UID != redactedValue {
		t.Errorf("cached session ids = %q/%q, want both %q",
			cachedAuth.Actor.Session.UID, cachedAuth.Session.UID, redactedValue)
	}
	for _, key := range []string{"api-key", "X-Api-Key", "headers.authorization"} {
		if got := cachedAuth.Unmapped[key]; got != redactedValue {
			t.Errorf("cached unmapped[%q] = %v, want %q", key, got, redactedValue)
		}
	}
	if cachedAuth.Unmapped["user"] != "alice" {
		t.Errorf("cached unmapped[user] = %v, want alice", cachedAuth.Unmapped["user"])
	}

	var storedAPIKey string
	if err := db.Raw(`
		SELECT event->'unmapped'->>'api-key' FROM dataset_events
		WHERE dataset = 'auth' AND event_time = ? AND source_key_hash = ?`,
		cachedTime, cachedKey.Hash(),
	).Scan(&storedAPIKey).Error; err != nil {
		t.Fatalf("read stored dataset event: %v", err)
	}
	if storedAPIKey != "key" {
		t.Errorf("stored api-key = %q, want the secret unchanged", storedAPIKey)
	}

	firstPage, err := reader.Evidence(context.Background(), "", alertID, intPointer(1), "")
	if err != nil {
		t.Fatalf("Evidence first page: %v", err)
	}
	if len(firstPage.Items) != 1 || firstPage.NextCursor == nil {
		t.Fatalf("first page = %d items, cursor %v, want one item and a cursor",
			len(firstPage.Items), firstPage.NextCursor)
	}
	secondPage, err := reader.Evidence(context.Background(), "", alertID, intPointer(1), *firstPage.NextCursor)
	if err != nil {
		t.Fatalf("Evidence second page: %v", err)
	}
	if len(secondPage.Items) != 1 || secondPage.NextCursor != nil {
		t.Fatalf("second page = %d items, cursor %v, want one item and no cursor",
			len(secondPage.Items), secondPage.NextCursor)
	}
	if secondPage.Items[0].ID != cached.ID {
		t.Errorf("second page id = %q, want %q", secondPage.Items[0].ID, cached.ID)
	}

	otherAlertID := insertReadAlert(t, db, readAlertFixture{
		Summary:      "Other evidence alert",
		FirstEventAt: testEventTime,
		LastEventAt:  testEventTime,
	})
	if _, err := reader.Evidence(context.Background(), "", otherAlertID, nil, *firstPage.NextCursor); !errors.Is(err, paging.ErrInvalidCursor) {
		t.Errorf("cursor from another alert error = %v, want ErrInvalidCursor", err)
	}
	uppercaseID := "ev_" + strings.ToUpper(hex.EncodeToString(missingKey.Hash()))
	uppercaseCursor := paging.EncodeCursor(testEventTime, uppercaseID, paging.HashParts("alert-evidence", alertID))
	if _, err := reader.Evidence(context.Background(), "", alertID, nil, uppercaseCursor); !errors.Is(err, paging.ErrInvalidCursor) {
		t.Errorf("uppercase evidence id error = %v, want ErrInvalidCursor", err)
	}
	for _, id := range []string{"not-a-uuid", "00000000-0000-0000-0000-000000000000"} {
		if _, err := reader.Evidence(context.Background(), "", id, nil, ""); !errors.Is(err, ErrAlertNotFound) {
			t.Errorf("Evidence(%q) error = %v, want ErrAlertNotFound", id, err)
		}
	}
}

// readAlertFixture describes one alerts row to insert for a read test.
type readAlertFixture struct {
	DetectionID     string
	Summary         string
	Severity        string
	Status          string
	FirstEventAt    time.Time
	LastEventAt     time.Time
	CreatedAt       time.Time
	Subject         ocsf.Event
	Details         map[string]string
	Identity        map[string]*string
	Coalescing      bool
	PreviousAlertID *string
}

func insertReadAlert(t *testing.T, db *gorm.DB, fixture readAlertFixture) string {
	t.Helper()
	if fixture.DetectionID == "" {
		fixture.DetectionID = "detection-a"
	}
	if fixture.Severity == "" {
		fixture.Severity = "HIGH"
	}
	if fixture.Status == "" {
		fixture.Status = "OPEN"
	}
	if fixture.CreatedAt.IsZero() {
		fixture.CreatedAt = fixture.FirstEventAt
	}
	identity := fixture.Identity
	if identity == nil {
		identity = map[string]*string{}
	}
	details := fixture.Details
	if details == nil {
		details = map[string]string{}
	}
	identityJSON, err := json.Marshal(identity)
	if err != nil {
		t.Fatalf("encode identity: %v", err)
	}
	subjectJSON, err := json.Marshal(fixture.Subject)
	if err != nil {
		t.Fatalf("encode subject: %v", err)
	}
	detailsJSON, err := json.Marshal(details)
	if err != nil {
		t.Fatalf("encode details: %v", err)
	}

	var alertID string
	err = db.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, details, severity, status, coalescing,
		                    first_event_at, last_event_at, evidence_count, occurrence_count,
		                    previous_alert_id, created_at)
		VALUES (?, '2026.11.14', gen_random_uuid()::text, 1, ?::jsonb, ?::jsonb, ?, ?::jsonb,
		        ?, ?, ?, ?, ?, 1, 1, ?, ?)
		RETURNING id::text`,
		fixture.DetectionID, string(identityJSON), string(subjectJSON), fixture.Summary,
		string(detailsJSON), fixture.Severity, fixture.Status, fixture.Coalescing,
		fixture.FirstEventAt, fixture.LastEventAt, fixture.PreviousAlertID, fixture.CreatedAt,
	).Scan(&alertID).Error
	if err != nil {
		t.Fatalf("insert alert %q: %v", fixture.Summary, err)
	}
	return alertID
}

func insertReadCase(t *testing.T, db *gorm.DB, alertID, detectionID, outcome, closureReason string) CaseReference {
	t.Helper()
	var reference CaseReference
	err := db.Raw(`
		INSERT INTO cases (title, status, severity, detection_id, first_event_at, last_event_at)
		VALUES ('Read case', 'OPEN', 'HIGH', ?, ?, ?)
		RETURNING id::text AS id, case_number`,
		detectionID, testEventTime, testEventTime,
	).Scan(&reference).Error
	if err != nil {
		t.Fatalf("insert case for alert %q: %v", alertID, err)
	}
	var outcomeValue, closureValue *string
	if outcome != "" {
		outcomeValue = &outcome
	}
	if closureReason != "" {
		closureValue = &closureReason
	}
	if err := db.Exec(
		"INSERT INTO case_alerts (case_id, alert_id, outcome, closure_reason) VALUES (?, ?, ?, ?)",
		reference.ID, alertID, outcomeValue, closureValue,
	).Error; err != nil {
		t.Fatalf("link alert %q to case %q: %v", alertID, reference.ID, err)
	}
	return reference
}

// listSeed names the six alerts every list test reads.
type listSeed struct {
	One, Two, Three, Four, Five, Six string
	TwoCase                          CaseReference
}

func seedListAlerts(t *testing.T, db *gorm.DB) listSeed {
	t.Helper()
	base := testEventTime
	seed := listSeed{
		One: insertReadAlert(t, db, readAlertFixture{
			DetectionID:  "detection-a",
			Summary:      "Brute force from web01",
			Severity:     "HIGH",
			Status:       "OPEN",
			FirstEventAt: base.Add(time.Hour),
			LastEventAt:  base.Add(3 * time.Hour),
			CreatedAt:    base.Add(5 * time.Hour),
		}),
		Two: insertReadAlert(t, db, readAlertFixture{
			DetectionID:  "detection-b",
			Summary:      "Brute force from db01",
			Severity:     "LOW",
			Status:       "OPEN",
			FirstEventAt: base,
			LastEventAt:  base.Add(2 * time.Hour),
			CreatedAt:    base.Add(4 * time.Hour),
		}),
		Three: insertReadAlert(t, db, readAlertFixture{
			DetectionID:  "detection-a",
			Summary:      "Beacon to c2",
			Severity:     "MEDIUM",
			Status:       "CLOSED",
			FirstEventAt: base.Add(-time.Hour),
			LastEventAt:  base.Add(time.Hour),
			CreatedAt:    base.Add(3 * time.Hour),
		}),
		Four: insertReadAlert(t, db, readAlertFixture{
			DetectionID:  "detection-b",
			Summary:      "100% evil",
			Severity:     "LOW",
			Status:       "OPEN",
			FirstEventAt: base.Add(-2 * time.Hour),
			LastEventAt:  base,
			CreatedAt:    base.Add(2 * time.Hour),
		}),
		Five: insertReadAlert(t, db, readAlertFixture{
			DetectionID:  "detection-a",
			Summary:      "Password spray",
			Severity:     "HIGH",
			Status:       "CLOSED",
			FirstEventAt: base.Add(-3 * time.Hour),
			LastEventAt:  base.Add(-time.Hour),
			CreatedAt:    base.Add(time.Hour),
		}),
		Six: insertReadAlert(t, db, readAlertFixture{
			DetectionID:  "detection-b",
			Summary:      "100x evil",
			Severity:     "HIGH",
			Status:       "OPEN",
			FirstEventAt: base.Add(-4 * time.Hour),
			LastEventAt:  base.Add(-2 * time.Hour),
			CreatedAt:    base,
		}),
	}
	twoCase := insertReadCase(t, db, seed.Two, "detection-b", "MALICIOUS", "CONFIRMED_THREAT")
	seed.TwoCase = twoCase
	insertReadCase(t, db, seed.Three, "detection-a", "ACCEPTED", "BENIGN_TRUE_POSITIVE")
	return seed
}

func listAlertIDs(t *testing.T, reader *Reader, filter ListFilter) []string {
	t.Helper()
	page, err := reader.List(context.Background(), "", filter)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return summaryIDs(page)
}

func summaryIDs(page Page[AlertSummary]) []string {
	ids := make([]string, len(page.Items))
	for index, item := range page.Items {
		ids[index] = item.ID
	}
	return ids
}

func expectPagingValidation(t *testing.T, err error, parameter string) {
	t.Helper()
	var validation paging.ValidationError
	if !errors.As(err, &validation) || validation.Parameter != parameter {
		t.Fatalf("error = %v, want paging.ValidationError naming %s", err, parameter)
	}
}

func intPointer(value int) *int {
	return &value
}

func timePointer(value time.Time) *time.Time {
	return &value
}

// insertReadOccurrence inserts one alert_occurrences row at a chosen time.
func insertReadOccurrence(t *testing.T, db *gorm.DB, alertID, runID string, first, last, observed time.Time) {
	t.Helper()
	var occurrenceID string
	err := db.Raw(`
		INSERT INTO alert_occurrences (alert_id, detection_run_id, new_evidence_count,
		                               first_event_at, last_event_at, observed_at)
		VALUES (?, ?, 1, ?, ?, ?)
		RETURNING id::text`,
		alertID, runID, first, last, observed,
	).Scan(&occurrenceID).Error
	if err != nil {
		t.Fatalf("insert occurrence for alert %q: %v", alertID, err)
	}
}

func insertReadEvidence(t *testing.T, db *gorm.DB, alertID string, sourceKey dataset.SourceKey, eventTime, observedAt time.Time) {
	t.Helper()
	err := db.Exec(`
		INSERT INTO alert_evidence (alert_id, source_key_hash, fetcher_instance_id,
		                            source_index, document_id, event_time, observed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		alertID, sourceKey.Hash(), sourceKey.FetcherInstanceID, sourceKey.Index,
		sourceKey.DocumentID, eventTime, observedAt,
	).Error
	if err != nil {
		t.Fatalf("insert evidence %q: %v", sourceKey.DocumentID, err)
	}
}

func TestRuntimeStatuses(t *testing.T) {
	database := databasetest.New(t)
	for detectionID, status := range map[string]string{
		"detection-a": "ENABLED",
		"detection-b": "SHADOW",
	} {
		if err := database.Exec(
			"INSERT INTO detection_runtime (detection_id, status) VALUES (?, ?)",
			detectionID, status,
		).Error; err != nil {
			t.Fatalf("insert runtime row for %q: %v", detectionID, err)
		}
	}

	statuses, err := RuntimeStatuses(context.Background(), database,
		[]string{"detection-a", "detection-b", "detection-missing"})
	if err != nil {
		t.Fatalf("RuntimeStatuses() error = %v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("RuntimeStatuses() = %v, want two rows", statuses)
	}
	if statuses["detection-a"] != RuntimeStatusEnabled || statuses["detection-b"] != RuntimeStatusShadow {
		t.Errorf("RuntimeStatuses() = %v, want ENABLED and SHADOW", statuses)
	}
	if _, found := statuses["detection-missing"]; found {
		t.Errorf("RuntimeStatuses() contains the detection without a row")
	}

	empty, err := RuntimeStatuses(context.Background(), database, nil)
	if err != nil {
		t.Fatalf("RuntimeStatuses(nil) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("RuntimeStatuses(nil) = %v, want an empty map", empty)
	}
}

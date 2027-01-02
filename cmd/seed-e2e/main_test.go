package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/detections"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/cases"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"github.com/goccy/go-yaml"
	"gorm.io/gorm"
)

const testPassword = "seed-e2e-test-password"

// expectedPurpose is one row of design D3's purpose table, copied here so the
// test fails when the seed drifts from the design.
type expectedPurpose struct {
	cases  int
	part   string
	status string
}

var expectedPurposes = map[string]expectedPurpose{
	"queue":              {120, partRotated, "OPEN"},
	"unassigned":         {12, partUnassigned, "OPEN"},
	"inProgress":         {8, partAlice, "IN_PROGRESS"},
	"markup":             {1, partRotated, "OPEN"},
	"manyEvidence":       {1, partAlice, "OPEN"},
	"expiredEvidence":    {1, partAlice, "OPEN"},
	"assign":             {3, partUnassigned, "OPEN"},
	"startWork":          {2, partAlice, "OPEN"},
	"conflict":           {2, partAlice, "OPEN"},
	"dialogs":            {2, partAlice, "OPEN"},
	"closeKeyboard":      {2, partAlice, "OPEN"},
	"closeConflict":      {2, partAlice, "OPEN"},
	"closeStateConflict": {2, partAlice, "OPEN"},
	"closeFault":         {2, partAlice, "OPEN"},
	"bulkClose":          {4, partAlice, "OPEN"},
	"closed":             {10, partAlice, "CLOSED"},
}

// fixedNow is a whole hour a few days in the past, so both databases in a
// determinism test see the same instant and the event retention never expires.
func fixedNow() time.Time {
	return time.Now().UTC().Truncate(time.Hour).Add(-72 * time.Hour)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// seedFixture is one test database with two active analysts the caller puts
// on call per part.
type seedFixture struct {
	database  *gorm.DB
	publicURL string
	service   *auth.Service
	admin     auth.Actor
	aliceID   string
	bobID     string
}

func newSeedFixture(t *testing.T) *seedFixture {
	t.Helper()

	database := databasetest.New(t)
	service, err := auth.NewService(t.Context(), database, auth.Settings{
		IdleTimeout:      30 * time.Minute,
		AbsoluteLifetime: 12 * time.Hour,
	}, testLogger())
	if err != nil {
		t.Fatalf("build auth service: %v", err)
	}

	admin, err := service.CreateAdmin(t.Context(), "admin@example.test", "E2E Admin", testPassword)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	actor := auth.Actor{
		UserID:      admin.ID,
		SessionID:   "00000000-0000-7000-8000-000000000001",
		Email:       admin.Email,
		DisplayName: admin.DisplayName,
		Roles:       []string{auth.RoleAdmin},
	}

	return &seedFixture{
		database:  database,
		publicURL: "http://127.0.0.1:8090",
		service:   service,
		admin:     actor,
		aliceID:   createAnalyst(t, service, actor, "alice@example.test", "Alice Analyst"),
		bobID:     createAnalyst(t, service, actor, "bob@example.test", "Bob Responder"),
	}
}

// createAnalyst creates an ACTIVE analyst the way the e2e setup does: the
// admin creates the invited user, hands out a reset token, and the user sets a
// password. On-call is set separately for each corpus part.
func createAnalyst(t *testing.T, service *auth.Service, actor auth.Actor, email, displayName string) string {
	t.Helper()

	user, err := service.CreateUser(t.Context(), actor, auth.ClientInfo{}, auth.CreateUserRequest{
		Email:       email,
		DisplayName: displayName,
		Roles:       []string{"ANALYST"},
	})
	if err != nil {
		t.Fatalf("create analyst %s: %v", email, err)
	}

	token, _, err := service.CreateResetToken(t.Context(), actor, auth.ClientInfo{}, user.User.ID)
	if err != nil {
		t.Fatalf("create reset token for %s: %v", email, err)
	}
	if err := service.UseResetToken(t.Context(), token, testPassword, auth.ClientInfo{}); err != nil {
		t.Fatalf("use reset token for %s: %v", email, err)
	}
	return user.User.ID
}

func (fixture *seedFixture) setOnCall(t *testing.T, userID string, onCall bool) {
	t.Helper()
	updated, err := fixture.service.SetOnCall(t.Context(), fixture.admin, auth.ClientInfo{}, userID, onCall)
	if err != nil {
		t.Fatalf("set on-call %s: %v", userID, err)
	}
	if updated.User.OnCall != onCall {
		t.Fatalf("on-call for %s = %v, want %v", userID, updated.User.OnCall, onCall)
	}
}

// seedPart sets the on-call state design D2 gives the part, then seeds it.
func seedPart(t *testing.T, fixture *seedFixture, part string, seed int64, now time.Time) Manifest {
	t.Helper()
	switch part {
	case partUnassigned:
		fixture.setOnCall(t, fixture.aliceID, false)
		fixture.setOnCall(t, fixture.bobID, false)
	case partRotated:
		fixture.setOnCall(t, fixture.aliceID, true)
		fixture.setOnCall(t, fixture.bobID, true)
	case partAlice:
		fixture.setOnCall(t, fixture.aliceID, true)
		fixture.setOnCall(t, fixture.bobID, false)
	default:
		t.Fatalf("unknown part %q", part)
	}
	return mustSeedPart(t, fixture, part, seed, now)
}

// seedAllParts runs the parts in order, then leaves both analysts on call as
// the setup does.
func seedAllParts(t *testing.T, fixture *seedFixture, seed int64, now time.Time) []Manifest {
	t.Helper()
	parts := make([]Manifest, 0, len(partOrder))
	for _, part := range partOrder {
		parts = append(parts, seedPart(t, fixture, part, seed, now))
	}
	fixture.setOnCall(t, fixture.aliceID, true)
	fixture.setOnCall(t, fixture.bobID, true)
	return parts
}

func mustSeedPart(t *testing.T, fixture *seedFixture, part string, seed int64, now time.Time) Manifest {
	t.Helper()
	manifest, err := seedCorpus(t.Context(), fixture.database, fixture.publicURL, part, seed, now, testLogger())
	if err != nil {
		t.Fatalf("seedCorpus(%s) error = %v", part, err)
	}
	if manifest.Part != part {
		t.Fatalf("manifest part = %q, want %q", manifest.Part, part)
	}
	return manifest
}

// mergeManifests joins the parts' manifests and checks they do not overlap.
func mergeManifests(t *testing.T, parts ...Manifest) Manifest {
	t.Helper()
	merged := Manifest{
		Seed:      parts[0].Seed,
		StartedAt: parts[0].StartedAt,
		Purposes:  make(map[string]PurposeManifest),
	}
	for _, part := range parts {
		if part.Seed != merged.Seed || !part.StartedAt.Equal(merged.StartedAt) {
			t.Fatalf("part %q has seed %d at %s, want %d at %s",
				part.Part, part.Seed, part.StartedAt, merged.Seed, merged.StartedAt)
		}
		for name, purpose := range part.Purposes {
			if _, duplicate := merged.Purposes[name]; duplicate {
				t.Fatalf("purpose %q appears in more than one part", name)
			}
			merged.Purposes[name] = purpose
		}
	}
	return merged
}

// onlyCase returns the one case of a purpose reserved for a single case.
func onlyCase(t *testing.T, manifest Manifest, purpose string) CaseEntry {
	t.Helper()
	cases := manifest.Purposes[purpose].Cases
	if len(cases) != 1 {
		t.Fatalf("%s cases = %d, want 1", purpose, len(cases))
	}
	return cases[0]
}

// caseRowForTest is one case column set the ownership and determinism tests
// compare.
type caseRowForTest struct {
	CaseNumber   int64     `gorm:"column:case_number"`
	Title        string    `gorm:"column:title"`
	Severity     string    `gorm:"column:severity"`
	AssigneeID   *string   `gorm:"column:assignee_user_id"`
	FirstEventAt time.Time `gorm:"column:first_event_at"`
	LastEventAt  time.Time `gorm:"column:last_event_at"`
	IncidentID   string    `gorm:"column:incident_id"`
}

func readCaseRows(t *testing.T, databaseConnection *gorm.DB) []caseRowForTest {
	t.Helper()
	var rows []caseRowForTest
	err := databaseConnection.Raw(`
		SELECT cases.case_number, cases.title, cases.severity,
		       cases.assignee_user_id::text AS assignee_user_id,
		       cases.first_event_at, cases.last_event_at,
		       alerts.identity->>'metadata.uid' AS incident_id
		FROM cases
		JOIN case_alerts ON case_alerts.case_id = cases.id
		JOIN alerts ON alerts.id = case_alerts.alert_id
		ORDER BY cases.case_number`).Scan(&rows).Error
	if err != nil {
		t.Fatalf("read case rows: %v", err)
	}
	return rows
}

// incidentPurpose recovers the purpose from an incident marker such as
// "queue-7"; purpose names never contain a dash.
func incidentPurpose(t *testing.T, incidentID string) string {
	t.Helper()
	index := strings.LastIndex(incidentID, "-")
	if index < 0 {
		t.Fatalf("incident %q has no case number", incidentID)
	}
	return incidentID[:index]
}

func countCases(t *testing.T, databaseConnection *gorm.DB) int64 {
	t.Helper()
	var count int64
	if err := databaseConnection.Raw("SELECT count(*) FROM cases").Scan(&count).Error; err != nil {
		t.Fatalf("count cases: %v", err)
	}
	return count
}

func evidenceRowsFor(t *testing.T, databaseConnection *gorm.DB, caseID string) int {
	t.Helper()
	var rows int
	err := databaseConnection.Raw(`
		SELECT count(alert_evidence.source_key_hash)
		FROM case_alerts
		JOIN alert_evidence ON alert_evidence.alert_id = case_alerts.alert_id
		WHERE case_alerts.case_id = ?`, caseID).Scan(&rows).Error
	if err != nil {
		t.Fatalf("count evidence of case %s: %v", caseID, err)
	}
	return rows
}

// TestSeededCorpus seeds the corpus once and reads it from several angles.
func TestSeededCorpus(t *testing.T) {
	fixture := newSeedFixture(t)
	now := fixedNow()
	started := time.Now()
	manifest := mergeManifests(t, seedAllParts(t, fixture, 1, now)...)
	t.Logf("corpus seed: %s", time.Since(started))
	timeline := cases.NewService(fixture.database, fixture.publicURL, maxSeedCasesPerHour)

	t.Run("purpose table", func(t *testing.T) {
		assertPurposeTable(t, fixture, manifest, now)
	})
	t.Run("markup subject", func(t *testing.T) {
		assertMarkupSubject(t, fixture, manifest)
	})
	t.Run("range edges", func(t *testing.T) {
		assertRangeEdges(t, fixture, now)
	})
	t.Run("expired evidence", func(t *testing.T) {
		assertExpiredEvidence(t, fixture, manifest, timeline)
	})
	t.Run("long evidence value", func(t *testing.T) {
		assertLongEvidenceValue(t, manifest, timeline)
	})
}

func assertPurposeTable(t *testing.T, fixture *seedFixture, manifest Manifest, now time.Time) {
	t.Helper()
	if manifest.Seed != 1 {
		t.Fatalf("manifest seed = %d, want 1", manifest.Seed)
	}
	if !manifest.StartedAt.Equal(now) {
		t.Fatalf("manifest startedAt = %s, want %s", manifest.StartedAt, now)
	}
	if len(manifest.Purposes) != len(expectedPurposes) {
		t.Fatalf("manifest purposes = %d, want %d", len(manifest.Purposes), len(expectedPurposes))
	}

	numbers := make(map[int64]string)
	total := 0
	for name, want := range expectedPurposes {
		purpose, ok := manifest.Purposes[name]
		if !ok {
			t.Fatalf("manifest has no purpose %q", name)
		}
		if len(purpose.Cases) != want.cases {
			t.Fatalf("purpose %q cases = %d, want %d", name, len(purpose.Cases), want.cases)
		}
		if purpose.TargetStatus != want.status {
			t.Fatalf("purpose %q target status = %q, want %q", name, purpose.TargetStatus, want.status)
		}

		for _, entry := range purpose.Cases {
			if entry.Number < 1 {
				t.Fatalf("purpose %q has case number %d", name, entry.Number)
			}
			if other, duplicate := numbers[entry.Number]; duplicate {
				t.Fatalf("case number %d appears in %q and %q", entry.Number, other, name)
			}
			numbers[entry.Number] = name

			var row struct {
				Title       string    `gorm:"column:title"`
				Severity    string    `gorm:"column:severity"`
				Status      string    `gorm:"column:status"`
				LastEventAt time.Time `gorm:"column:last_event_at"`
			}
			if err := fixture.database.Raw(
				"SELECT title, severity, status, last_event_at FROM cases WHERE id = ?", entry.ID,
			).Scan(&row).Error; err != nil {
				t.Fatalf("read case %d: %v", entry.Number, err)
			}
			if row.Title != entry.Title {
				t.Fatalf("case %d title = %q, manifest says %q", entry.Number, row.Title, entry.Title)
			}
			if row.Severity != entry.Severity {
				t.Fatalf("case %d severity = %q, manifest says %q", entry.Number, row.Severity, entry.Severity)
			}
			if row.Status != entry.Status {
				t.Fatalf("case %d status = %q, manifest says %q", entry.Number, row.Status, entry.Status)
			}
			if !row.LastEventAt.Equal(entry.LastEventAt) {
				t.Fatalf("case %d lastEventAt = %s, manifest says %s",
					entry.Number, row.LastEventAt, entry.LastEventAt)
			}
		}
		total += len(purpose.Cases)
	}

	if count := countCases(t, fixture.database); count != int64(total) {
		t.Fatalf("cases = %d, manifest lists %d", count, total)
	}

	var coverage []struct {
		CaseID   string `gorm:"column:case_id"`
		Alerts   int    `gorm:"column:alerts"`
		Evidence int    `gorm:"column:evidence"`
	}
	err := fixture.database.Raw(`
		SELECT cases.id::text AS case_id,
		       count(DISTINCT alerts.id) AS alerts,
		       count(alert_evidence.source_key_hash) AS evidence
		FROM cases
		JOIN case_alerts ON case_alerts.case_id = cases.id
		JOIN alerts ON alerts.id = case_alerts.alert_id
		LEFT JOIN alert_evidence ON alert_evidence.alert_id = alerts.id
		GROUP BY cases.id`).Scan(&coverage).Error
	if err != nil {
		t.Fatalf("read case coverage: %v", err)
	}
	if len(coverage) != total {
		t.Fatalf("cases with an alert = %d, want %d", len(coverage), total)
	}
	for _, row := range coverage {
		if row.Alerts != 1 {
			t.Fatalf("case %s has %d alerts, want 1", row.CaseID, row.Alerts)
		}
		if row.Evidence < 1 {
			t.Fatalf("case %s has no evidence", row.CaseID)
		}
	}

	var detections, severities int
	if err := fixture.database.Raw(
		"SELECT count(DISTINCT detection_id), count(DISTINCT severity) FROM cases",
	).Row().Scan(&detections, &severities); err != nil {
		t.Fatalf("count detections and severities: %v", err)
	}
	if detections != len(seedDetections) {
		t.Fatalf("distinct detections = %d, want %d", detections, len(seedDetections))
	}
	if severities != len(incidentSeverities) {
		t.Fatalf("distinct severities = %d, want %d", severities, len(incidentSeverities))
	}

	var recentQueueSeverities int
	err = fixture.database.Raw(`
		SELECT count(DISTINCT cases.severity)
		FROM cases
		JOIN case_alerts ON case_alerts.case_id = cases.id
		JOIN alerts ON alerts.id = case_alerts.alert_id
		WHERE alerts.identity->>'metadata.uid' LIKE 'queue-%'
		  AND cases.last_event_at >= ?`, now.Add(-24*time.Hour)).Scan(&recentQueueSeverities).Error
	if err != nil {
		t.Fatalf("count recent queue severities: %v", err)
	}
	if recentQueueSeverities != len(incidentSeverities) {
		t.Fatalf("queue severities in the last 24 hours = %d, want %d",
			recentQueueSeverities, len(incidentSeverities))
	}
}

func assertMarkupSubject(t *testing.T, fixture *seedFixture, manifest Manifest) {
	t.Helper()
	markup := onlyCase(t, manifest, "markup")

	var subject string
	err := fixture.database.Raw(`
		SELECT alerts.subject::text
		FROM case_alerts
		JOIN alerts ON alerts.id = case_alerts.alert_id
		WHERE case_alerts.case_id = ?`, markup.ID).Scan(&subject).Error
	if err != nil {
		t.Fatalf("read markup alert subject: %v", err)
	}
	var decoded struct {
		Actor struct {
			User struct {
				Name string `json:"name"`
			} `json:"user"`
		} `json:"actor"`
	}
	if err := json.Unmarshal([]byte(subject), &decoded); err != nil {
		t.Fatalf("decode markup subject %q: %v", subject, err)
	}
	if decoded.Actor.User.Name != markupUserID {
		t.Fatalf("markup subject user name = %q, want %q", decoded.Actor.User.Name, markupUserID)
	}
}

func assertRangeEdges(t *testing.T, fixture *seedFixture, now time.Time) {
	t.Helper()
	var eventTimes []time.Time
	if err := fixture.database.Raw(
		"SELECT event_time FROM dataset_events WHERE dataset = ?", e2eDatasetName,
	).Scan(&eventTimes).Error; err != nil {
		t.Fatalf("read seed event times: %v", err)
	}
	if len(eventTimes) == 0 {
		t.Fatal("seed wrote no events")
	}

	edges := make(map[string]time.Time)
	for _, expression := range rangeEdgeExpressions {
		edge, err := paging.ParseTime(expression, now)
		if err != nil {
			t.Fatalf("parse range edge %q: %v", expression, err)
		}
		edges[expression] = edge
	}
	for _, at := range eventTimes {
		at = at.UTC()
		if at.After(now.Add(-eventFutureMargin)) {
			t.Fatalf("event at %s is later than now-2m", at)
		}
		if at.Before(now.Add(-corpusSpan)) {
			t.Fatalf("event at %s is older than now-30d", at)
		}
		for name, edge := range edges {
			if withinMargin(at, edge) {
				t.Fatalf("event at %s is too close to %s", at, name)
			}
		}
	}
}

// withinMargin reports whether at is less than the edge margin from edge.
func withinMargin(at, edge time.Time) bool {
	distance := at.Sub(edge)
	if distance < 0 {
		distance = -distance
	}
	return distance < eventEdgeMargin
}

func assertExpiredEvidence(t *testing.T, fixture *seedFixture, manifest Manifest,
	timeline *cases.Service) {
	t.Helper()
	expired := onlyCase(t, manifest, "expiredEvidence")
	if rows := evidenceRowsFor(t, fixture.database, expired.ID); rows != 2 {
		t.Fatalf("expiredEvidence evidence = %d, want 2", rows)
	}

	var cached int64
	if err := fixture.database.Raw(
		"SELECT count(*) FROM dataset_events WHERE dataset = ?", e2eExpiringDatasetName,
	).Scan(&cached).Error; err != nil {
		t.Fatalf("count expiring events: %v", err)
	}
	if cached != 0 {
		t.Fatalf("expiring dataset still holds %d events", cached)
	}

	page, err := timeline.Timeline(t.Context(), "", expired.ID, cases.KindEvidence, nil, "")
	if err != nil {
		t.Fatalf("read expiredEvidence timeline: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("expiredEvidence timeline items = %d, want 2", len(page.Items))
	}
	for _, item := range page.Items {
		if item.SourceID == "" {
			t.Fatal("expiredEvidence timeline item has no source id")
		}
		if string(item.OCSF) != "null" {
			t.Fatalf("expiredEvidence timeline OCSF = %s, want null", item.OCSF)
		}
	}
}

func assertLongEvidenceValue(t *testing.T, manifest Manifest, timeline *cases.Service) {
	t.Helper()
	manyEvidence := onlyCase(t, manifest, "manyEvidence")

	page, err := timeline.Timeline(t.Context(), "", manyEvidence.ID, cases.KindEvidence, nil, "")
	if err != nil {
		t.Fatalf("read manyEvidence timeline: %v", err)
	}
	if len(page.Items) != 40 {
		t.Fatalf("manyEvidence timeline items = %d, want 40", len(page.Items))
	}
	longValue := strings.Repeat("a", longEvidenceRunes)
	for _, item := range page.Items {
		var event struct {
			Actor struct {
				User struct {
					Name string `json:"name"`
				} `json:"user"`
			} `json:"actor"`
		}
		if err := json.Unmarshal(item.OCSF, &event); err != nil {
			t.Fatalf("decode manyEvidence OCSF: %v", err)
		}
		if event.Actor.User.Name == longValue {
			return
		}
	}
	t.Fatalf("manyEvidence timeline has no %d-character target user id", longEvidenceRunes)
}

// normalizedCase is one case reduced to what must be equal across runs.
type normalizedCase struct {
	Number       int64
	Title        string
	Severity     string
	FirstEventAt time.Time
	LastEventAt  time.Time
	Ownership    string
}

// normalizedCases normalises the rotation to a position against the first
// rotated case, so two databases whose UUID order differs still compare equal.
func normalizedCases(t *testing.T, rows []caseRowForTest, fixture *seedFixture) []normalizedCase {
	t.Helper()
	firstRotated := ""
	for _, row := range rows {
		if expectedPurposes[incidentPurpose(t, row.IncidentID)].part == partRotated {
			if row.AssigneeID != nil {
				firstRotated = *row.AssigneeID
			}
			break
		}
	}
	normalized := make([]normalizedCase, len(rows))
	for index, row := range rows {
		ownership := ""
		switch expectedPurposes[incidentPurpose(t, row.IncidentID)].part {
		case partUnassigned:
			if row.AssigneeID == nil {
				ownership = "none"
			} else {
				ownership = "assigned"
			}
		case partAlice:
			if row.AssigneeID != nil && *row.AssigneeID == fixture.aliceID {
				ownership = "alice"
			} else {
				ownership = "not-alice"
			}
		case partRotated:
			if row.AssigneeID != nil && *row.AssigneeID == firstRotated {
				ownership = "rotated-0"
			} else {
				ownership = "rotated-1"
			}
		}
		normalized[index] = normalizedCase{
			Number:       row.CaseNumber,
			Title:        row.Title,
			Severity:     row.Severity,
			FirstEventAt: row.FirstEventAt.UTC(),
			LastEventAt:  row.LastEventAt.UTC(),
			Ownership:    ownership,
		}
	}
	return normalized
}

func TestCorpusIsDeterministic(t *testing.T) {
	first := newSeedFixture(t)
	second := newSeedFixture(t)
	now := fixedNow()

	seedAllParts(t, first, 1, now)
	seedAllParts(t, second, 1, now)

	firstCases := normalizedCases(t, readCaseRows(t, first.database), first)
	secondCases := normalizedCases(t, readCaseRows(t, second.database), second)
	if len(firstCases) != len(secondCases) {
		t.Fatalf("case counts differ: %d and %d", len(firstCases), len(secondCases))
	}
	if !slices.Equal(firstCases, secondCases) {
		for index := range firstCases {
			if firstCases[index] != secondCases[index] {
				t.Fatalf("case %d differs: %+v and %+v", index, firstCases[index], secondCases[index])
			}
		}
		t.Fatal("normalized cases differ")
	}
}

func TestAddCreatesOneCase(t *testing.T) {
	fixture := newSeedFixture(t)
	now := fixedNow()
	seedAllParts(t, fixture, 1, now)
	before := countCases(t, fixture.database)

	reference, err := seedCase(t.Context(), fixture.database, fixture.publicURL,
		"Refresh: a new case arrived", detection.SeverityHigh, now.Add(2*time.Hour), testLogger())
	if err != nil {
		t.Fatalf("seedCase() error = %v", err)
	}
	if after := countCases(t, fixture.database); after != before+1 {
		t.Fatalf("cases after add = %d, want %d", after, before+1)
	}

	var row struct {
		CaseNumber int64  `gorm:"column:case_number"`
		Title      string `gorm:"column:title"`
		Severity   string `gorm:"column:severity"`
		Status     string `gorm:"column:status"`
	}
	if err := fixture.database.Raw(`
		SELECT case_number, title, severity, status
		FROM cases WHERE id = ?`, reference.ID).Scan(&row).Error; err != nil {
		t.Fatalf("read added case: %v", err)
	}
	if row.CaseNumber != reference.Number {
		t.Fatalf("add printed number %d, database says %d", reference.Number, row.CaseNumber)
	}
	if row.Title != "Refresh: a new case arrived" || row.Severity != "HIGH" || row.Status != "OPEN" {
		t.Fatalf("added case = %+v, want the requested title, HIGH, OPEN", row)
	}

	var printed bytes.Buffer
	if status := writeJSONLine(&printed, io.Discard, reference); status != 0 {
		t.Fatalf("writeJSONLine status = %d, want 0", status)
	}
	var decoded CaseRef
	if err := json.Unmarshal(printed.Bytes(), &decoded); err != nil {
		t.Fatalf("decode printed reference %q: %v", printed.String(), err)
	}
	if decoded != reference {
		t.Fatalf("printed reference = %+v, want %+v", decoded, reference)
	}
}

func TestAddUsesDatabaseClockMargin(t *testing.T) {
	fixture := newSeedFixture(t)
	var databaseNow time.Time
	if err := fixture.database.Raw("SELECT now()").Scan(&databaseNow).Error; err != nil {
		t.Fatalf("read the database clock: %v", err)
	}

	reference, err := seedCase(t.Context(), fixture.database, fixture.publicURL,
		"Add at the database clock", detection.SeverityHigh, databaseNow, testLogger())
	if err != nil {
		t.Fatalf("seedCase() error = %v", err)
	}
	if reference.Number < 1 {
		t.Fatalf("add returned case number %d", reference.Number)
	}

	var windowEnd time.Time
	if err := fixture.database.Raw(
		"SELECT window_end FROM detection_runs ORDER BY started_at DESC LIMIT 1",
	).Scan(&windowEnd).Error; err != nil {
		t.Fatalf("read the add run window: %v", err)
	}
	want := databaseNow.Add(-eventFutureMargin).Truncate(time.Second)
	if !windowEnd.Equal(want) {
		t.Fatalf("add window end = %s, want %s", windowEnd, want)
	}
}

func TestAddsInOneWindowFindTheirOwnCases(t *testing.T) {
	fixture := newSeedFixture(t)
	now := fixedNow()

	first, err := addIncident("First add in one window", detection.SeverityHigh, now)
	if err != nil {
		t.Fatalf("build the first add: %v", err)
	}
	second, err := addIncident("Second add in one window", detection.SeverityHigh, now)
	if err != nil {
		t.Fatalf("build the second add: %v", err)
	}

	store := dataset.NewPostgresStore(fixture.database)
	if err := writeAddEvents(t.Context(), fixture.database, store,
		[]incident{first, second}, now); err != nil {
		t.Fatalf("write two add events: %v", err)
	}
	registry, registrations, err := seedRegistry()
	if err != nil {
		t.Fatalf("build the seed registry: %v", err)
	}

	var references []CaseRef
	for index, item := range []incident{first, second} {
		if err := runIncidentWindows(t.Context(), fixture.database, store, registry, registrations,
			fixture.publicURL, []incident{item}, false, testLogger()); err != nil {
			t.Fatalf("run add %d: %v", index+1, err)
		}
		reference, err := readAddedCase(t.Context(), fixture.database, item.ID)
		if err != nil {
			t.Fatalf("read add %d: %v", index+1, err)
		}
		references = append(references, reference)
	}

	if references[0].ID == references[1].ID || references[0].Number == references[1].Number {
		t.Fatalf("two adds in one window returned the same case: %+v and %+v",
			references[0], references[1])
	}
	if count := countCases(t, fixture.database); count != 2 {
		t.Fatalf("cases after two adds = %d, want 2", count)
	}
}

func TestAddMarkersAreUnique(t *testing.T) {
	fixture := newSeedFixture(t)
	now := fixedNow()

	first, err := seedCase(t.Context(), fixture.database, fixture.publicURL,
		"First same-second add", detection.SeverityHigh, now, testLogger())
	if err != nil {
		t.Fatalf("first seedCase() error = %v", err)
	}
	second, err := seedCase(t.Context(), fixture.database, fixture.publicURL,
		"Second same-second add", detection.SeverityHigh, now, testLogger())
	if err != nil {
		t.Fatalf("second seedCase() error = %v", err)
	}
	if first.Number == second.Number || first.ID == second.ID {
		t.Fatalf("two adds in one second returned the same case: %+v and %+v", first, second)
	}
	if count := countCases(t, fixture.database); count != 2 {
		t.Fatalf("cases after two adds = %d, want 2", count)
	}
}

func TestCorpusPartsAssignTheirOwnFirstOwners(t *testing.T) {
	fixture := newSeedFixture(t)
	now := fixedNow()

	unassigned := seedPart(t, fixture, partUnassigned, 1, now)
	assertPurposeKeys(t, unassigned, "unassigned", "assign")
	for _, purpose := range unassigned.Purposes {
		for _, entry := range purpose.Cases {
			if entry.AssigneeID != nil {
				t.Fatalf("unassigned case %d has assignee %s", entry.Number, *entry.AssigneeID)
			}
		}
	}

	rotated := seedPart(t, fixture, partRotated, 1, now)
	assertPurposeKeys(t, rotated, "queue", "markup")
	rotatedRows := casesOfPart(t, fixture, partRotated)
	if len(rotatedRows) != 121 {
		t.Fatalf("rotated cases = %d, want 121", len(rotatedRows))
	}
	seen := make(map[string]bool)
	for index, row := range rotatedRows {
		if row.AssigneeID == nil {
			t.Fatalf("rotated case %d has no assignee", row.CaseNumber)
		}
		if index > 0 && *row.AssigneeID == *rotatedRows[index-1].AssigneeID {
			t.Fatalf("rotated cases do not alternate at %d", index)
		}
		seen[*row.AssigneeID] = true
	}
	if len(seen) != 2 || !seen[fixture.aliceID] || !seen[fixture.bobID] {
		t.Fatalf("rotated assignees = %d users, want Alice and Bob", len(seen))
	}

	alice := seedPart(t, fixture, partAlice, 1, now)
	assertPurposeKeys(t, alice,
		"inProgress", "manyEvidence", "expiredEvidence", "startWork", "conflict",
		"dialogs", "closeKeyboard", "closeConflict", "closeStateConflict", "closeFault",
		"bulkClose", "closed")
	aliceRows := casesOfPart(t, fixture, partAlice)
	if len(aliceRows) != 38 {
		t.Fatalf("alice cases = %d, want 38", len(aliceRows))
	}
	for _, row := range aliceRows {
		if row.AssigneeID == nil || *row.AssigneeID != fixture.aliceID {
			t.Fatalf("alice-part case %d assignee = %v, want Alice", row.CaseNumber, row.AssigneeID)
		}
	}
}

func assertPurposeKeys(t *testing.T, manifest Manifest, want ...string) {
	t.Helper()
	got := make([]string, 0, len(manifest.Purposes))
	for name := range manifest.Purposes {
		got = append(got, name)
	}
	slices.Sort(got)
	want = slices.Clone(want)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("part %q purposes = %v, want %v", manifest.Part, got, want)
	}
}

// casesOfPart returns the cases whose incident purpose belongs to part.
func casesOfPart(t *testing.T, fixture *seedFixture, part string) []caseRowForTest {
	t.Helper()
	var selected []caseRowForTest
	for _, row := range readCaseRows(t, fixture.database) {
		if expectedPurposes[incidentPurpose(t, row.IncidentID)].part == part {
			selected = append(selected, row)
		}
	}
	return selected
}

func TestRangeEdgesCoverEveryConsolePreset(t *testing.T) {
	source, err := os.ReadFile("../../web/src/features/cases/timeRange.ts")
	if err != nil {
		t.Fatalf("read the console time ranges: %v", err)
	}
	presetPattern := regexp.MustCompile(`from:\s*"(now[^"]*)"`)
	matches := presetPattern.FindAllStringSubmatch(string(source), -1)
	if len(matches) == 0 {
		t.Fatal("timeRange.ts declares no now-based presets")
	}
	want := make([]string, 0, len(matches))
	for _, match := range matches {
		want = append(want, match[1])
	}
	got := slices.Clone(rangeEdgeExpressions)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("rangeEdgeExpressions = %v, want the console presets %v", got, want)
	}
}

func TestPlaceCorpusNeedsSafeWindows(t *testing.T) {
	_, err := placeCorpusIncidents(corpusPlans(1), nil, fixedNow())
	if err == nil {
		t.Fatal("placeCorpusIncidents with no safe windows returned no error")
	}
	if !strings.Contains(err.Error(), "no safe") {
		t.Fatalf("placeCorpusIncidents error = %q, want it to name the missing safe windows", err)
	}
}

func TestUnassignedPartNeedsEmptyDatabase(t *testing.T) {
	fixture := newSeedFixture(t)
	now := fixedNow()
	if _, err := seedCase(t.Context(), fixture.database, fixture.publicURL,
		"Existing add case", detection.SeverityHigh, now, testLogger()); err != nil {
		t.Fatalf("seed an add case: %v", err)
	}

	_, err := seedCorpus(t.Context(), fixture.database, fixture.publicURL,
		partUnassigned, 1, now, testLogger())
	if !errors.Is(err, ErrWrongPartOrder) {
		t.Fatalf("seedCorpus(unassigned) error = %v, want ErrWrongPartOrder", err)
	}
	if !strings.Contains(err.Error(), "empty") {
		t.Fatalf("seedCorpus(unassigned) error = %q, want it to ask for an empty database", err)
	}
}

func TestCorpusPartsRefuseOutOfOrder(t *testing.T) {
	fixture := newSeedFixture(t)
	now := fixedNow()

	assertPartRefused(t, fixture, partRotated, now, "unassigned", 0)
	assertPartRefused(t, fixture, partAlice, now, "unassigned", 0)

	seedPart(t, fixture, partUnassigned, 1, now)
	if count := countCases(t, fixture.database); count != 15 {
		t.Fatalf("cases after unassigned = %d, want 15", count)
	}
	assertPartRefused(t, fixture, partUnassigned, now, "empty", 15)
	assertPartRefused(t, fixture, partAlice, now, "rotated", 15)

	seedPart(t, fixture, partRotated, 1, now)
	if count := countCases(t, fixture.database); count != 136 {
		t.Fatalf("cases after rotated = %d, want 136", count)
	}
	assertPartRefused(t, fixture, partRotated, now, "", 136)

	seedPart(t, fixture, partAlice, 1, now)
	if count := countCases(t, fixture.database); count != 174 {
		t.Fatalf("cases after alice = %d, want 174", count)
	}
	assertPartRefused(t, fixture, partAlice, now, "", 174)
}

func assertPartRefused(t *testing.T, fixture *seedFixture, part string, now time.Time,
	mention string, wantCases int64) {
	t.Helper()
	before := countCases(t, fixture.database)
	if before != wantCases {
		t.Fatalf("cases before refusing %s = %d, want %d", part, before, wantCases)
	}
	_, err := seedCorpus(t.Context(), fixture.database, fixture.publicURL, part, 1, now, testLogger())
	if !errors.Is(err, ErrWrongPartOrder) {
		t.Fatalf("seedCorpus(%s) error = %v, want ErrWrongPartOrder", part, err)
	}
	if mention != "" && !strings.Contains(err.Error(), mention) {
		t.Fatalf("seedCorpus(%s) error = %q, want it to name %q", part, err, mention)
	}
	if after := countCases(t, fixture.database); after != before {
		t.Fatalf("refused %s part changed the case count from %d to %d", part, before, after)
	}
}

func TestRunRefusesNonE2EDatabases(t *testing.T) {
	refused := []string{
		"simple_siem",
		"simple_siem_e2e-x",
		"simple_siem_e2e_Console",
		"postgres",
		"",
	}
	for _, name := range refused {
		for _, subcommand := range []string{"corpus", "add"} {
			t.Run(subcommand+"/"+name, func(t *testing.T) {
				args := []string{subcommand}
				if subcommand == "corpus" {
					args = append(args, "--part", partUnassigned)
				} else {
					args = append(args, "--title", "Refused", "--severity", "LOW")
				}
				var stdout, stderr bytes.Buffer
				status := run(context.Background(), args, databaseEnvironment(name), &stdout, &stderr)
				if status != 2 {
					t.Fatalf("run(%s) status = %d, want 2; stderr: %s", subcommand, status, stderr.String())
				}
				if !strings.Contains(stderr.String(), databaseNamePattern) {
					t.Fatalf("run(%s) stderr = %q, want the accepted pattern", subcommand, stderr.String())
				}
			})
		}
	}

	accepted := []string{"simple_siem_e2e", "simple_siem_e2e_console"}
	for _, name := range accepted {
		var stdout, stderr bytes.Buffer
		args := []string{"corpus", "--part", partUnassigned}
		status := run(context.Background(), args, databaseEnvironment(name), &stdout, &stderr)
		if status == 2 || strings.Contains(stderr.String(), databaseNamePattern) {
			t.Fatalf("run(corpus) refused %q: status %d, stderr %s", name, status, stderr.String())
		}
	}
}

// databaseEnvironment points the command at a port nothing listens on, so a
// connection attempt fails with exit 1 instead of the guard's exit 2.
func databaseEnvironment(name string) func(string) string {
	return func(key string) string {
		switch key {
		case databaseURLVariable:
			return "postgres://seed:seed@127.0.0.1:1/" + name + "?sslmode=disable"
		case "SIMPLE_SIEM_ENV":
			return "development"
		default:
			return ""
		}
	}
}

func TestRunRefusesDbnameOverride(t *testing.T) {
	const databaseURL = "postgres://seed:seed@127.0.0.1:1/simple_siem_e2e?sslmode=disable&dbname=simple_siem"
	for _, subcommand := range []string{"corpus", "add"} {
		t.Run(subcommand, func(t *testing.T) {
			args := []string{subcommand}
			if subcommand == "corpus" {
				args = append(args, "--part", partUnassigned)
			} else {
				args = append(args, "--title", "Refused", "--severity", "LOW")
			}
			var stdout, stderr bytes.Buffer
			status := run(context.Background(), args, databaseURLEnvironment(databaseURL), &stdout, &stderr)
			if status != 2 {
				t.Fatalf("run(%s) status = %d, want 2; stderr: %s", subcommand, status, stderr.String())
			}
			if !strings.Contains(stderr.String(), databaseNamePattern) {
				t.Fatalf("run(%s) stderr = %q, want the accepted pattern", subcommand, stderr.String())
			}
		})
	}
}

// databaseURLEnvironment points the command at one exact database URL.
func databaseURLEnvironment(databaseURL string) func(string) string {
	return func(key string) string {
		switch key {
		case databaseURLVariable:
			return databaseURL
		case "SIMPLE_SIEM_ENV":
			return "development"
		default:
			return ""
		}
	}
}

// TestProductRegistryHasNoSeedDetections replaces the old go-list check: the
// product must not import seed code, but more importantly its registry must
// never contain a seed-only detection id.
func TestProductRegistryHasNoSeedDetections(t *testing.T) {
	if len(detections.All) == 0 {
		t.Fatal("detections.All is empty")
	}
	for _, registration := range detections.All {
		manifest, err := config.ParseDetectionManifest(registration.Manifest)
		if err != nil {
			t.Fatalf("parse product detection manifest: %v", err)
		}
		if strings.HasPrefix(manifest.ID, "e2e-") {
			t.Errorf("product registry contains the seed detection %q", manifest.ID)
		}
	}
}

func TestReleaseBuildsOnlyTheProductBinary(t *testing.T) {
	packagePattern := regexp.MustCompile(`(?:^|\s)(\.{1,2}/[^\s"\\]+)`)

	dockerfile, readErr := os.ReadFile("../../Dockerfile")
	if readErr != nil {
		t.Fatalf("read Dockerfile: %v", readErr)
	}
	buildStatements := 0
	for _, statement := range logicalLines(string(dockerfile)) {
		if !strings.Contains(statement.text, "go build") {
			continue
		}
		buildStatements++
		packages := packagePattern.FindAllStringSubmatch(statement.text, -1)
		if len(packages) == 0 {
			t.Fatalf("Dockerfile:%d: go build names no relative package", statement.number)
		}
		for _, match := range packages {
			if match[1] != "./cmd/simple-siem" {
				t.Fatalf("Dockerfile:%d: go build names %s, want only ./cmd/simple-siem", statement.number, match[1])
			}
		}
	}
	if buildStatements == 0 {
		t.Fatal("Dockerfile: no go build line found")
	}

	release, readErr := os.ReadFile("../../.github/workflows/release.yml")
	if readErr != nil {
		t.Fatalf("read release workflow: %v", readErr)
	}
	targetPattern := regexp.MustCompile(`--target\s+(\S+)`)
	for lineNumber, line := range strings.Split(string(release), "\n") {
		for _, match := range targetPattern.FindAllStringSubmatch(line, -1) {
			if match[1] != "runtime" {
				t.Fatalf("release.yml:%d: builds target %s, want only runtime", lineNumber+1, match[1])
			}
		}
	}
}

type releaseWorkflowStep struct {
	Name            string `yaml:"name"`
	Uses            string `yaml:"uses"`
	Run             string `yaml:"run"`
	If              string `yaml:"if"`
	ContinueOnError bool   `yaml:"continue-on-error"`
	With            struct {
		PersistCredentials *bool  `yaml:"persist-credentials"`
		CosignRelease      string `yaml:"cosign-release"`
		Version            string `yaml:"version"`
	} `yaml:"with"`
}

type releaseWorkflowJob struct {
	Permissions map[string]string     `yaml:"permissions"`
	Steps       []releaseWorkflowStep `yaml:"steps"`
}

type releaseWorkflow struct {
	Permissions map[string]string             `yaml:"permissions"`
	Jobs        map[string]releaseWorkflowJob `yaml:"jobs"`
}

func TestReleaseWorkflowVerifiesBeforePromotion(t *testing.T) {
	data, readErr := os.ReadFile("../../.github/workflows/release.yml")
	if readErr != nil {
		t.Fatalf("read release workflow: %v", readErr)
	}
	if !strings.Contains(string(data), "\npermissions: {}\n") {
		t.Errorf("release workflow must set global permissions: {}")
	}
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatalf("parse release workflow: %v", err)
	}
	if len(workflow.Permissions) != 0 {
		t.Errorf("global permissions = %v, want none", workflow.Permissions)
	}

	gate, hasGate := workflow.Jobs["gate"]
	if !hasGate {
		t.Fatal("release workflow has no gate job")
	}
	if want := map[string]string{"contents": "read"}; !maps.Equal(gate.Permissions, want) {
		t.Errorf("gate permissions = %v, want %v", gate.Permissions, want)
	}
	publish, hasPublish := workflow.Jobs["publish"]
	if !hasPublish {
		t.Fatal("release workflow has no publish job")
	}
	wantPublish := map[string]string{"contents": "read", "packages": "write", "id-token": "write"}
	if !maps.Equal(publish.Permissions, wantPublish) {
		t.Errorf("publish permissions = %v, want %v", publish.Permissions, wantPublish)
	}

	for jobName, job := range workflow.Jobs {
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "${{") {
				t.Errorf("%s step %q has an expression in its run script", jobName, step.Name)
			}
			if strings.HasPrefix(step.Uses, "actions/checkout@") &&
				(step.With.PersistCredentials == nil || *step.With.PersistCredentials) {
				t.Errorf("%s step %q persists checkout credentials", jobName, step.Name)
			}
		}
	}

	findTool := func(prefix string) (releaseWorkflowStep, bool) {
		for _, step := range publish.Steps {
			if strings.HasPrefix(step.Uses, prefix) {
				return step, true
			}
		}
		return releaseWorkflowStep{}, false
	}
	pinPattern := regexp.MustCompile(`@[0-9a-f]{40}$`)
	cosignInstaller, hasCosignInstaller := findTool("sigstore/cosign-installer@")
	if !hasCosignInstaller {
		t.Error("publish job does not install cosign")
	} else {
		if !pinPattern.MatchString(cosignInstaller.Uses) {
			t.Errorf("cosign installer is not pinned to a commit SHA: %s", cosignInstaller.Uses)
		}
		if cosignInstaller.With.CosignRelease == "" || cosignInstaller.With.CosignRelease == "main" || cosignInstaller.With.CosignRelease == "latest" {
			t.Errorf("cosign release is not pinned: %q", cosignInstaller.With.CosignRelease)
		}
	}
	trivyInstaller, hasTrivyInstaller := findTool("aquasecurity/setup-trivy@")
	if !hasTrivyInstaller {
		t.Error("publish job does not install Trivy")
	} else {
		if !pinPattern.MatchString(trivyInstaller.Uses) {
			t.Errorf("Trivy installer is not pinned to a commit SHA: %s", trivyInstaller.Uses)
		}
		if trivyInstaller.With.Version == "" || trivyInstaller.With.Version == "latest" {
			t.Errorf("Trivy version is not pinned: %q", trivyInstaller.With.Version)
		}
	}

	findRun := func(label, substring string) int {
		found := -1
		for index, step := range publish.Steps {
			if !strings.Contains(step.Run, substring) {
				continue
			}
			if found != -1 {
				t.Errorf("publish job has more than one %s step", label)
			}
			found = index
		}
		if found == -1 {
			t.Errorf("publish job has no %s step", label)
		}
		return found
	}

	buildIndex := findRun("candidate build", "docker buildx build")
	attestationIndex := findRun("attestation verification", ".SBOM")
	scanIndex := findRun("image scan", "trivy image")
	signIndex := findRun("candidate signature", "cosign sign")
	signatureVerifyIndex := findRun("signature verification", "cosign verify")
	promoteIndex := findRun("promotion", "docker buildx imagetools create")

	if buildIndex >= 0 {
		run := publish.Steps[buildIndex].Run
		for _, required := range []string{"--provenance=mode=max", "--sbom=true", "push-by-digest=true"} {
			if !strings.Contains(run, required) {
				t.Errorf("candidate build is missing %s", required)
			}
		}
		for _, forbidden := range []string{"--provenance=false", "--sbom=false"} {
			if strings.Contains(run, forbidden) {
				t.Errorf("candidate build disables attestations with %s", forbidden)
			}
		}
	}
	if attestationIndex >= 0 {
		run := publish.Steps[attestationIndex].Run
		for _, required := range []string{
			"docker buildx imagetools inspect",
			"sha256sum",
			".SBOM",
			".Provenance",
			"linux/amd64",
			"linux/arm64",
			"vnd.docker.reference.type",
			"vnd.docker.reference.digest",
			"AMD64_DIGEST",
			"ARM64_DIGEST",
		} {
			if !strings.Contains(run, required) {
				t.Errorf("attestation verification is missing %s", required)
			}
		}
	}
	if scanIndex >= 0 {
		run := publish.Steps[scanIndex].Run
		for _, required := range []string{"$AMD64_DIGEST", "$ARM64_DIGEST", "--exit-code 1", "--severity HIGH,CRITICAL"} {
			if !strings.Contains(run, required) {
				t.Errorf("image scan is missing %s", required)
			}
		}
	}
	if signIndex >= 0 {
		run := publish.Steps[signIndex].Run
		if !strings.Contains(run, "$IMAGE@$DIGEST") || !strings.Contains(run, "--yes") {
			t.Error("candidate sign step must sign the verified digest with keyless confirmation")
		}
		if strings.Contains(run, "--key") {
			t.Error("candidate sign step must use keyless signing, not a key")
		}
	}
	if signatureVerifyIndex >= 0 {
		run := publish.Steps[signatureVerifyIndex].Run
		for _, required := range []string{
			"--certificate-identity",
			"https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml@${GITHUB_REF}",
			"--certificate-oidc-issuer",
			"https://token.actions.githubusercontent.com",
			"$IMAGE@$DIGEST",
		} {
			if !strings.Contains(run, required) {
				t.Errorf("signature verification is missing %s", required)
			}
		}
		if strings.Contains(run, "--key") || strings.Contains(run, "verify-attestation") {
			t.Error("signature verification must check the keyless image signature")
		}
	}
	if promoteIndex >= 0 {
		run := publish.Steps[promoteIndex].Run
		if !strings.Contains(run, `"$IMAGE@$DIGEST"`) {
			t.Error("promotion must reference the verified digest")
		}
	}

	orderedSteps := []int{buildIndex, attestationIndex, scanIndex, signIndex, signatureVerifyIndex, promoteIndex}
	for index := 0; index+1 < len(orderedSteps); index++ {
		if orderedSteps[index] >= 0 && orderedSteps[index+1] >= 0 && orderedSteps[index] >= orderedSteps[index+1] {
			t.Errorf("release steps are out of order: %v", orderedSteps)
		}
	}
	if promoteIndex >= 0 && promoteIndex != len(publish.Steps)-1 {
		t.Errorf("promotion is not the last publish step, got index %d of %d", promoteIndex, len(publish.Steps))
	}
	for _, index := range orderedSteps {
		if index < 0 {
			continue
		}
		step := publish.Steps[index]
		if step.If != "" || step.ContinueOnError {
			t.Errorf("step %q can be skipped or continue on error", step.Name)
		}
	}
}

func TestSeedLoginMatch(t *testing.T) {
	fixture := newSeedFixture(t)
	fixture.setOnCall(t, fixture.aliceID, true)
	now := fixedNow()

	result, err := seedLoginMatch(t.Context(), fixture.database, fixture.publicURL, now, testLogger())
	if err != nil {
		t.Fatalf("seedLoginMatch() error = %v", err)
	}
	wantWindowEnd := now.Truncate(5 * time.Minute)
	if !result.WindowEnd.Equal(wantWindowEnd) {
		t.Errorf("windowEnd = %s, want %s", result.WindowEnd, wantWindowEnd)
	}
	if result.ID == "" || result.Number < 1 || result.RunID == "" {
		t.Fatalf("result = %+v, want a case and run", result)
	}

	var run struct {
		DetectionID   string `gorm:"column:detection_id"`
		Status        string `gorm:"column:status"`
		Mode          string `gorm:"column:mode"`
		Trigger       string `gorm:"column:trigger"`
		AlertsCreated int    `gorm:"column:alerts_created"`
	}
	if err := fixture.database.Raw(`
		SELECT detection_id, status, mode, trigger, alerts_created
		FROM detection_runs WHERE id = ?`, result.RunID).Scan(&run).Error; err != nil {
		t.Fatalf("read login match run: %v", err)
	}
	if run.DetectionID != "brute-force-then-success" || run.Status != "OK" ||
		run.Mode != "ENABLED" || run.Trigger != "SCHEDULED" || run.AlertsCreated != 1 {
		t.Errorf("run = %+v, want a scheduled ENABLED OK match with one alert", run)
	}

	var storedCase struct {
		DetectionID string  `gorm:"column:detection_id"`
		Title       string  `gorm:"column:title"`
		AssigneeID  *string `gorm:"column:assignee_user_id"`
	}
	if err := fixture.database.Raw(`
		SELECT detection_id, title, assignee_user_id::text AS assignee_user_id
		FROM cases WHERE id = ?`, result.ID).Scan(&storedCase).Error; err != nil {
		t.Fatalf("read login match case: %v", err)
	}
	if storedCase.DetectionID != "brute-force-then-success" ||
		storedCase.Title != "10 failed logons, then a success" {
		t.Errorf("case = %+v, want the login detection case", storedCase)
	}
	if storedCase.AssigneeID == nil || *storedCase.AssigneeID != fixture.aliceID {
		t.Errorf("case assignee = %v, want the on-call analyst", storedCase.AssigneeID)
	}

	var watermark time.Time
	if err := fixture.database.Raw(
		"SELECT dataset_watermark FROM datasets WHERE name = 'auth_events'").Scan(&watermark).Error; err != nil {
		t.Fatalf("read auth_events watermark: %v", err)
	}
	if !watermark.Equal(wantWindowEnd) {
		t.Errorf("auth_events watermark = %s, want %s", watermark, wantWindowEnd)
	}

	var evidenceCount int
	if err := fixture.database.Raw(`
		SELECT alerts.evidence_count FROM alerts
		JOIN case_alerts ON case_alerts.alert_id = alerts.id
		WHERE case_alerts.case_id = ?`, result.ID).Scan(&evidenceCount).Error; err != nil {
		t.Fatalf("read login match evidence count: %v", err)
	}
	if evidenceCount != 11 {
		t.Errorf("evidence count = %d, want 11 (10 failures and a success)", evidenceCount)
	}
}

func TestDetectionStateFixtures(t *testing.T) {
	fixture := newSeedFixture(t)
	fixture.setOnCall(t, fixture.aliceID, true)
	now := fixedNow()
	if _, err := seedLoginMatch(t.Context(), fixture.database, fixture.publicURL, now, testLogger()); err != nil {
		t.Fatalf("seedLoginMatch() error = %v", err)
	}

	if err := setDetectionState(t.Context(), fixture.database, "failed"); err != nil {
		t.Fatalf("setDetectionState(failed) error = %v", err)
	}
	summaries, err := detection.LastRuns(t.Context(), fixture.database, []string{"brute-force-then-success"})
	if err != nil {
		t.Fatalf("LastRuns() error = %v", err)
	}
	if summary := summaries["brute-force-then-success"]; summary.Status != detection.RunStatusFailed ||
		summary.Trigger != detection.TriggerScheduled || summary.Mode != detection.RunModeEnabled {
		t.Errorf("last run after failed state = %+v, want a failed scheduled ENABLED run", summary)
	}
	progress, err := detection.ScheduledProgress(t.Context(), fixture.database, []string{"brute-force-then-success"})
	if err != nil {
		t.Fatalf("ScheduledProgress() error = %v", err)
	}
	if failures := progress["brute-force-then-success"].Failures; failures != 1 {
		t.Errorf("scheduled failures = %d, want 1", failures)
	}

	if err := setDetectionState(t.Context(), fixture.database, "disabled"); err != nil {
		t.Fatalf("setDetectionState(disabled) error = %v", err)
	}
	var status string
	if err := fixture.database.Raw(
		"SELECT status FROM detection_runtime WHERE detection_id = 'brute-force-then-success'").Scan(&status).Error; err != nil {
		t.Fatalf("read detection runtime: %v", err)
	}
	if status != "DISABLED" {
		t.Errorf("runtime status = %q, want DISABLED", status)
	}

	if err := setDetectionState(t.Context(), fixture.database, "bogus"); err == nil {
		t.Error("setDetectionState(bogus) error = nil, want an invalid state error")
	}
}

// logicalLine is one shell command with the line number it starts on.
type logicalLine struct {
	number int
	text   string
}

// logicalLines joins backslash continuations into whole commands.
func logicalLines(text string) []logicalLine {
	var statements []logicalLine
	current := ""
	startLine := 0
	for index, line := range strings.Split(text, "\n") {
		lineNumber := index + 1
		trimmed := strings.TrimRight(line, " \t")
		if startLine == 0 {
			startLine = lineNumber
		}
		if strings.HasSuffix(trimmed, `\`) {
			current += strings.TrimSuffix(trimmed, `\`) + " "
			continue
		}
		current += trimmed
		statements = append(statements, logicalLine{number: startLine, text: current})
		current = ""
		startLine = 0
	}
	if startLine != 0 {
		statements = append(statements, logicalLine{number: startLine, text: current})
	}
	return statements
}

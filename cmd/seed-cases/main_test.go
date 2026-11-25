package main

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

const (
	smallCases      = 2000
	smallOpen       = 100
	smallAnalysts   = 4
	smallDetections = 5
	// perDay is hourly*23+burst; one arrival an hour keeps the 2,000 cases
	// spread over weeks, so the old-open arithmetic is visible.
	smallHourly = 1
	smallBurst  = 10
	// nonAnalystUserID sorts before every seeded analyst id, so an
	// unrestricted round-robin would hand it cases first.
	nonAnalystUserID = "00000000-0000-0000-0000-000000000001"
)

type seededRow struct {
	CaseNumber  int64
	Status      string
	Severity    string
	DetectionID string
	Assignee    string
	CreatedAt   float64
	ClosedAt    sql.NullFloat64
}

func smallOptions() seedOptions {
	return seedOptions{
		cases:      smallCases,
		open:       smallOpen,
		analysts:   smallAnalysts,
		detections: smallDetections,
		hourly:     smallHourly,
		burst:      smallBurst,
	}
}

func TestSeedSmallVolume(t *testing.T) {
	db, databaseURL := newVolumeDatabase(t)
	if _, err := database.Migrate(context.Background(), db); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}
	// The seed refuses only a non-empty cases table, so another user may exist.
	if err := db.Exec(`
		INSERT INTO users (id, email, display_name, status)
		VALUES (?, 'observer@example.com', 'Observer', 'ACTIVE')`,
		nonAnalystUserID).Error; err != nil {
		t.Fatalf("insert a non-analyst user: %v", err)
	}

	summary, err := seed(context.Background(), databaseURL, smallOptions())
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if summary.cases != smallCases || summary.open != 60 || summary.inProgress != 40 ||
		summary.closed != 1900 || summary.analysts != smallAnalysts {
		t.Errorf("summary = %+v, want 2000 cases, 60 open, 40 in progress, 1900 closed, 4 analysts", summary)
	}

	for _, check := range []struct {
		name  string
		query string
		want  int64
	}{
		{"cases", "SELECT count(*) FROM cases", 2000},
		{"open", "SELECT count(*) FROM cases WHERE status = 'OPEN'", 60},
		{"in progress", "SELECT count(*) FROM cases WHERE status = 'IN_PROGRESS'", 40},
		{"closed", "SELECT count(*) FROM cases WHERE status = 'CLOSED'", 1900},
		{"high severity", "SELECT count(*) FROM cases WHERE severity = 'HIGH'", 200},
		{"medium severity", "SELECT count(*) FROM cases WHERE severity = 'MEDIUM'", 600},
		{"low severity", "SELECT count(*) FROM cases WHERE severity = 'LOW'", 1200},
		{"alerts", "SELECT count(*) FROM alerts", 2000},
		{"case alerts", "SELECT count(*) FROM case_alerts", 2000},
		{
			"analysts",
			`SELECT count(*) FROM users
			 JOIN user_roles ON user_roles.user_id = users.id
			 WHERE users.email LIKE 'analyst-%@example.com' AND user_roles.role_name = 'ANALYST'`,
			smallAnalysts,
		},
		{
			"assigned when not open",
			`SELECT count(*) FROM cases
			 WHERE (status = 'IN_PROGRESS' OR status = 'CLOSED') AND assignee_user_id IS NULL`,
			0,
		},
		{
			"closed fields",
			`SELECT count(*) FROM cases
			 WHERE status = 'CLOSED'
			   AND (outcome IS NULL OR closure_reason IS NULL OR conclusion IS NULL
			        OR closed_at IS NULL OR closed_by IS NULL OR closed_by <> assignee_user_id)`,
			0,
		},
		{
			"alert status matches case",
			`SELECT count(*) FROM alerts
			 JOIN cases ON alerts.identity_hash = 'seed-' || (cases.case_number - 1)
			 WHERE (alerts.status = 'OPEN') <> (cases.status <> 'CLOSED')`,
			0,
		},
		{
			"old open cases",
			`SELECT count(*) FROM cases
			 WHERE status <> 'CLOSED'
			   AND case_number > 80
			   AND created_at < (SELECT max(created_at) FROM cases) - interval '24 hours'`,
			20,
		},
	} {
		if got := queryCount(t, db, check.query); got != check.want {
			t.Errorf("%s = %d, want %d", check.name, got, check.want)
		}
	}

	if got := queryCount(t, db,
		"SELECT count(*) FROM cases WHERE assignee_user_id = ? OR closed_by = ?",
		nonAnalystUserID, nonAnalystUserID); got != 0 {
		t.Errorf("%d cases assigned to or closed by the non-analyst user, want 0", got)
	}

	unassigned := queryCount(t, db, "SELECT count(*) FROM cases WHERE status <> 'CLOSED' AND assignee_user_id IS NULL")
	if share := float64(unassigned) / float64(smallOpen); math.Abs(share-0.20) > 0.02 {
		t.Errorf("unassigned share of open cases = %.2f, want 0.20 ± 0.02", share)
	}

	if got := queryCount(t, db, "SELECT last_value FROM case_number_seq"); got != smallCases {
		t.Errorf("case_number_seq last_value = %d, want %d", got, smallCases)
	}
}

func TestSeedIsDeterministic(t *testing.T) {
	firstDatabase, firstURL := newVolumeDatabase(t)
	firstSummary, err := seed(context.Background(), firstURL, smallOptions())
	if err != nil {
		t.Fatalf("first seed: %v", err)
	}
	secondDatabase, secondURL := newVolumeDatabase(t)
	secondSummary, err := seed(context.Background(), secondURL, smallOptions())
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}

	first := loadSeededRows(t, firstDatabase, firstSummary.end)
	second := loadSeededRows(t, secondDatabase, secondSummary.end)
	if len(first) != len(second) {
		t.Fatalf("rows = %d and %d, want the same count", len(first), len(second))
	}
	for index := range first {
		if first[index] != second[index] {
			t.Fatalf("row %d differs:\nfirst:  %+v\nsecond: %+v", index+1, first[index], second[index])
		}
	}
}

func TestSeedRefusesOtherDatabase(t *testing.T) {
	db, databaseURL := databasetest.NewUnmigrated(t)

	_, err := seed(context.Background(), databaseURL, smallOptions())
	if err == nil {
		t.Fatal("seed accepted a database whose name does not end in _volume")
	}
	if !strings.Contains(err.Error(), "ends in _volume") {
		t.Errorf("error %q does not name the rule", err)
	}

	var hasCases bool
	if err := db.Raw("SELECT to_regclass('public.cases') IS NOT NULL").Scan(&hasCases).Error; err != nil {
		t.Fatalf("check cases table: %v", err)
	}
	if hasCases {
		t.Error("seed migrated the refused database")
	}
}

func TestSeedRefusesSeededDatabase(t *testing.T) {
	db, databaseURL := newVolumeDatabase(t)
	options := seedOptions{cases: 100, open: 10, analysts: 2, detections: 2, hourly: 1, burst: 10}
	if _, err := seed(context.Background(), databaseURL, options); err != nil {
		t.Fatalf("first seed: %v", err)
	}

	before := queryCount(t, db, "SELECT count(*) FROM cases")

	_, err := seed(context.Background(), databaseURL, options)
	if err == nil {
		t.Fatal("seed accepted a database whose cases table holds rows")
	}
	if !strings.Contains(err.Error(), "already holds rows") {
		t.Errorf("error %q does not name the rule", err)
	}
	if after := queryCount(t, db, "SELECT count(*) FROM cases"); after != before {
		t.Errorf("cases = %d after the refusal, want %d", after, before)
	}
}

func TestRunSeedsAndPrintsCounts(t *testing.T) {
	_, databaseURL := newVolumeDatabase(t)

	var stdout, stderr bytes.Buffer
	status := run(context.Background(), []string{
		"--cases", "100", "--open", "10", "--analysts", "2", "--detections", "2",
		"--hourly", "1", "--burst", "10",
	}, func(string) string { return databaseURL }, &stdout, &stderr)
	if status != 0 {
		t.Fatalf("run = %d, want 0; stderr: %s", status, stderr.String())
	}
	output := stdout.String()
	for _, expected := range []string{"100 cases", "6 open", "4 in progress", "90 closed", "2 analysts"} {
		if !strings.Contains(output, expected) {
			t.Errorf("stdout is missing %q:\n%s", expected, output)
		}
	}
}

func TestRunRefusesDbnameOverride(t *testing.T) {
	const databaseURL = "postgres://seed:seed@127.0.0.1:1/decoy_volume?sslmode=disable&dbname=simple_siem"
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), []string{
		"--cases", "10", "--open", "5", "--analysts", "1", "--detections", "1",
		"--hourly", "1", "--burst", "1",
	}, func(string) string { return databaseURL }, &stdout, &stderr)
	if status != 1 {
		t.Fatalf("run = %d, want 1; stderr: %s", status, stderr.String())
	}
	if !strings.Contains(stderr.String(), "ends in _volume") {
		t.Errorf("stderr = %q, want the volume name rule", stderr.String())
	}
}

func TestRunRejectsInvalidFlags(t *testing.T) {
	for _, testCase := range []struct {
		name string
		args []string
	}{
		{"zero cases", []string{"--cases", "0"}},
		{"zero open", []string{"--open", "0"}},
		{"negative analysts", []string{"--analysts", "-1"}},
		{"zero detections", []string{"--detections", "0"}},
		{"zero hourly", []string{"--hourly", "0"}},
		{"zero burst", []string{"--burst", "0"}},
		{"open above cases", []string{"--cases", "10", "--open", "11"}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var stderr bytes.Buffer
			status := run(context.Background(), testCase.args, func(string) string { return "" }, io.Discard, &stderr)
			if status != 2 {
				t.Errorf("run = %d, want 2 (usage); stderr: %s", status, stderr.String())
			}
			if stderr.Len() == 0 {
				t.Error("run printed no usage error")
			}
		})
	}
}

func newVolumeDatabase(t *testing.T) (*gorm.DB, string) {
	t.Helper()
	return databasetest.NewUnmigratedWithSuffix(t, "_volume")
}

func loadSeededRows(t *testing.T, db *gorm.DB, end time.Time) []seededRow {
	t.Helper()
	var rows []seededRow
	err := db.Raw(`
		SELECT
			cases.case_number,
			cases.status,
			cases.severity,
			cases.detection_id,
			COALESCE(users.email, '') AS assignee,
			EXTRACT(EPOCH FROM (cases.created_at - ?::timestamptz)) AS created_at,
			CASE WHEN cases.closed_at IS NULL THEN NULL
			     ELSE EXTRACT(EPOCH FROM (cases.closed_at - ?::timestamptz)) END AS closed_at
		FROM cases
		LEFT JOIN users ON users.id = cases.assignee_user_id
		ORDER BY cases.case_number`, end, end).Scan(&rows).Error
	if err != nil {
		t.Fatalf("load seeded rows: %v", err)
	}
	if len(rows) != smallCases {
		t.Fatalf("rows = %d, want %d", len(rows), smallCases)
	}
	return rows
}

func queryCount(t *testing.T, db *gorm.DB, query string, args ...any) int64 {
	t.Helper()
	var count int64
	if err := db.Raw(query, args...).Scan(&count).Error; err != nil {
		t.Fatalf("query count: %v\n%s", err, query)
	}
	return count
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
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
	databaseURL := newVolumeDatabase(t)

	summary, err := seed(context.Background(), databaseURL, smallOptions())
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if summary.cases != smallCases || summary.open != 60 || summary.inProgress != 40 ||
		summary.closed != 1900 || summary.analysts != smallAnalysts {
		t.Errorf("summary = %+v, want 2000 cases, 60 open, 40 in progress, 1900 closed, 4 analysts", summary)
	}

	db := openDatabase(t, databaseURL)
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

	unassigned := queryCount(t, db, "SELECT count(*) FROM cases WHERE status <> 'CLOSED' AND assignee_user_id IS NULL")
	if share := float64(unassigned) / float64(smallOpen); math.Abs(share-0.20) > 0.02 {
		t.Errorf("unassigned share of open cases = %.2f, want 0.20 ± 0.02", share)
	}

	if got := queryCount(t, db, "SELECT last_value FROM case_number_seq"); got != smallCases {
		t.Errorf("case_number_seq last_value = %d, want %d", got, smallCases)
	}
}

func TestSeedIsDeterministic(t *testing.T) {
	firstURL := newVolumeDatabase(t)
	firstSummary, err := seed(context.Background(), firstURL, smallOptions())
	if err != nil {
		t.Fatalf("first seed: %v", err)
	}
	secondURL := newVolumeDatabase(t)
	secondSummary, err := seed(context.Background(), secondURL, smallOptions())
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}

	first := loadSeededRows(t, openDatabase(t, firstURL), firstSummary.end)
	second := loadSeededRows(t, openDatabase(t, secondURL), secondSummary.end)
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
	databaseURL := newTestDatabase(t, "seed_"+randomSuffix(t))

	_, err := seed(context.Background(), databaseURL, smallOptions())
	if err == nil {
		t.Fatal("seed accepted a database whose name does not end in _volume")
	}
	if !strings.Contains(err.Error(), "ends in _volume") {
		t.Errorf("error %q does not name the rule", err)
	}

	db := openDatabase(t, databaseURL)
	var hasCases bool
	if err := db.Raw("SELECT to_regclass('public.cases') IS NOT NULL").Scan(&hasCases).Error; err != nil {
		t.Fatalf("check cases table: %v", err)
	}
	if hasCases {
		t.Error("seed migrated the refused database")
	}
}

func TestSeedRefusesSeededDatabase(t *testing.T) {
	databaseURL := newVolumeDatabase(t)
	options := seedOptions{cases: 100, open: 10, analysts: 2, detections: 2, hourly: 1, burst: 10}
	if _, err := seed(context.Background(), databaseURL, options); err != nil {
		t.Fatalf("first seed: %v", err)
	}

	db := openDatabase(t, databaseURL)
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
	databaseURL := newVolumeDatabase(t)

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

func newVolumeDatabase(t *testing.T) string {
	t.Helper()
	return newTestDatabase(t, "seed_"+randomSuffix(t)+"_volume")
}

func newTestDatabase(t *testing.T, name string) string {
	t.Helper()
	checkDatabaseEnvironment(t)
	admin := adminConnection(t)
	adminDatabase, err := admin.DB()
	if err != nil {
		t.Fatalf("get PostgreSQL connection pool: %v", err)
	}
	if err := admin.Exec("CREATE DATABASE " + name).Error; err != nil {
		_ = adminDatabase.Close()
		t.Fatalf("create database %s: %v", name, err)
	}
	_ = adminDatabase.Close()

	t.Cleanup(func() { dropDatabase(t, name) })
	return connectionURL(name)
}

func dropDatabase(t *testing.T, name string) {
	t.Helper()
	admin := adminConnection(t)
	adminDatabase, err := admin.DB()
	if err != nil {
		t.Errorf("get PostgreSQL connection pool to drop %s: %v", name, err)
		return
	}
	defer func() { _ = adminDatabase.Close() }()
	if err := admin.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)").Error; err != nil {
		t.Errorf("drop database %s: %v", name, err)
	}
}

func adminConnection(t *testing.T) *gorm.DB {
	t.Helper()
	admin, err := database.Open(context.Background(), config.Config{
		DatabaseURL: connectionURL(os.Getenv("POSTGRES_DB")),
	})
	if err != nil {
		t.Fatalf("connect to PostgreSQL: %v", err)
	}
	return admin
}

func openDatabase(t *testing.T, databaseURL string) *gorm.DB {
	t.Helper()
	db, err := database.Open(context.Background(), config.Config{DatabaseURL: databaseURL})
	if err != nil {
		t.Fatalf("connect to test database: %v", err)
	}
	t.Cleanup(func() {
		sqlDatabase, err := db.DB()
		if err == nil {
			_ = sqlDatabase.Close()
		}
	})
	return db
}

func checkDatabaseEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{"POSTGRES_HOST", "POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"} {
		if os.Getenv(name) == "" {
			t.Fatalf("%s is not set; run tests through make", name)
		}
	}
}

func connectionURL(databaseName string) string {
	address := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(os.Getenv("POSTGRES_USER"), os.Getenv("POSTGRES_PASSWORD")),
		Host:   net.JoinHostPort(os.Getenv("POSTGRES_HOST"), "5432"),
		Path:   "/" + databaseName,
	}
	query := address.Query()
	query.Set("sslmode", "disable")
	address.RawQuery = query.Encode()
	return address.String()
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("generate database suffix: %v", err)
	}
	return hex.EncodeToString(suffix)
}

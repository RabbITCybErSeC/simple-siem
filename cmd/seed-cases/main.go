package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"gorm.io/gorm"
)

const usage = `usage: seed-cases [flags]

Writes a deterministic Phase 2a case volume: 250,000 cases with 5,000 open,
arrivals at 100 an hour with a 1,000-an-hour burst every day. The connection URL
comes from SIMPLE_SIEM_DATABASE_URL; its database name must end in _volume and
its cases table must be empty.`

// md5 gives every analyst the same id on every run, so the id-order assignment
// is reproducible.
const seedAnalystsSQL = `
INSERT INTO users (id, email, display_name, status)
SELECT
    md5('simple-siem-analyst-' || number)::uuid,
    'analyst-' || number || '@example.com',
    'Analyst ' || number,
    'ACTIVE'
FROM generate_series(0, ?::bigint - 1) AS numbers(number)`

const seedAnalystRolesSQL = `
INSERT INTO user_roles (user_id, role_name)
SELECT users.id, 'ANALYST'
FROM users
JOIN generate_series(0, ?::bigint - 1) AS numbers(number)
    ON users.email = 'analyst-' || number || '@example.com'`

// Every column comes from arithmetic on the arrival number. The cases are
// inserted first, so alerts reuse their detection, severity, status and times
// instead of repeating the formulas.
const seedCasesSQL = `
WITH input AS (
    SELECT
        ?::bigint AS total_cases,
        ?::bigint AS newest_open,
        ?::bigint AS old_open,
        ?::bigint AS stride,
        ?::bigint AS analysts,
        ?::bigint AS detections,
        ?::bigint AS hourly,
        ?::bigint AS burst,
        ?::timestamptz AS end_time
),
numbers AS (
    SELECT input.*, arrival
    FROM input
    CROSS JOIN LATERAL generate_series(0, input.total_cases - 1) AS arrivals(arrival)
),
placed AS (
    SELECT
        numbers.*,
        arrival / (23 * hourly + burst) AS day,
        arrival % (23 * hourly + burst) AS position
    FROM numbers
),
hours AS (
    SELECT
        placed.*,
        CASE
            WHEN position < burst THEN 10
            WHEN (position - burst) / hourly < 10 THEN (position - burst) / hourly
            ELSE (position - burst) / hourly + 1
        END AS hour_back,
        CASE
            WHEN position < burst THEN position * 3600 / burst
            ELSE (position - burst) % hourly * 3600 / hourly
        END AS second_offset
    FROM placed
),
timed AS (
    SELECT
        hours.*,
        end_time
            - (day * 24 + hour_back) * interval '1 hour'
            - second_offset * interval '1 second' AS created_at
    FROM hours
),
events AS (
    SELECT
        timed.*,
        created_at - ((arrival % 10) + 1) * interval '1 minute' AS last_event_at
    FROM timed
),
classified AS (
    SELECT
        events.*,
        last_event_at - (arrival % 120) * interval '1 minute' AS first_event_at,
        arrival < newest_open
            OR (arrival >= newest_open
                AND old_open > 0
                AND (arrival - newest_open) % stride = 0
                AND (arrival - newest_open) / stride < old_open) AS is_open
    FROM events
),
closed AS (
    SELECT
        classified.*,
        CASE
            WHEN is_open THEN NULL
            ELSE LEAST(created_at + ((arrival % 48) + 1) * interval '1 hour', end_time)
        END AS closed_at
    FROM classified
),
analyst_order AS (
    SELECT users.id, row_number() OVER (ORDER BY users.id) - 1 AS position
    FROM users
    JOIN user_roles ON user_roles.user_id = users.id
    WHERE user_roles.role_name = 'ANALYST'
)
INSERT INTO cases (
    case_number, title, status, severity, detection_id, assignee_user_id,
    outcome, closure_reason, conclusion, closed_by, first_event_at, last_event_at,
    last_activity_at, closed_at, created_at, updated_at
)
SELECT
    arrival + 1,
    'Seed case ' || arrival || ' ' || (ARRAY[
        'Brute force', 'Impossible travel', 'Admin login', 'Malware beacon',
        'Data exfiltration', 'Phishing click', 'Privilege escalation', 'Suspicious script'
    ])[((arrival % 8) + 1)::int],
    CASE
        WHEN is_open AND arrival % 5 < 3 THEN 'OPEN'
        WHEN is_open THEN 'IN_PROGRESS'
        ELSE 'CLOSED'
    END,
    CASE
        WHEN arrival % 10 = 0 THEN 'HIGH'
        WHEN arrival % 10 <= 3 THEN 'MEDIUM'
        ELSE 'LOW'
    END,
    CASE WHEN arrival % 7 = 0 THEN 'detection-0' ELSE 'detection-' || (arrival % detections) END,
    CASE WHEN is_open AND arrival % 5 = 0 THEN NULL ELSE analyst_order.id END,
    CASE WHEN is_open THEN NULL WHEN arrival % 3 = 0 THEN 'MALICIOUS' ELSE 'ACCEPTED' END,
    CASE WHEN is_open THEN NULL ELSE (ARRAY[
        'FALSE_POSITIVE', 'BENIGN_TRUE_POSITIVE', 'AUTHORIZED_ACTIVITY', 'DUPLICATE',
        'INSUFFICIENT_EVIDENCE', 'CONFIRMED_THREAT', 'OTHER'
    ])[((arrival % 7) + 1)::int] END,
    CASE WHEN is_open THEN NULL ELSE 'Seeded volume case ' || arrival || '.' END,
    CASE WHEN is_open THEN NULL ELSE analyst_order.id END,
    first_event_at,
    last_event_at,
    COALESCE(closed_at, created_at),
    closed_at,
    created_at,
    COALESCE(closed_at, created_at)
FROM closed
LEFT JOIN analyst_order ON analyst_order.position = arrival % analysts`

const seedAlertsSQL = `
INSERT INTO alerts (
    detection_id, detection_version, identity_hash, identity_schema_version,
    identity, subject, summary, severity, status, first_event_at, last_event_at,
    evidence_count, created_at, access_classification, access_tags
)
SELECT
    detection_id,
    'seed',
    'seed-' || (case_number - 1),
    1,
    '{}'::jsonb,
    '{}'::jsonb,
    'Seed case ' || (case_number - 1),
    severity,
    CASE WHEN status = 'CLOSED' THEN 'CLOSED' ELSE 'OPEN' END,
    first_event_at,
    last_event_at,
    1,
    created_at,
    'CLASSIFIED',
    CASE (case_number - 1) % 4
        WHEN 0 THEN '["identity"]'::jsonb
        WHEN 1 THEN '["hr"]'::jsonb
        WHEN 2 THEN '["general"]'::jsonb
        ELSE '["hr","identity"]'::jsonb
    END
FROM cases`

const seedCaseAlertsSQL = `
INSERT INTO case_alerts (case_id, alert_id, outcome, closure_reason, created_at)
SELECT cases.id, alerts.id, cases.outcome, cases.closure_reason, cases.created_at
FROM cases
JOIN alerts ON alerts.identity_hash = 'seed-' || (cases.case_number - 1)`

const setCaseNumberSQL = `SELECT setval('case_number_seq', ?::bigint)`

const seedCountsSQL = `
SELECT
    (SELECT count(*) FROM cases) AS cases,
    (SELECT count(*) FROM cases WHERE status = 'OPEN') AS open,
    (SELECT count(*) FROM cases WHERE status = 'IN_PROGRESS') AS in_progress,
    (SELECT count(*) FROM cases WHERE status = 'CLOSED') AS closed,
    (SELECT count(*) FROM user_roles WHERE role_name = 'ANALYST') AS analysts`

const vacuumSQL = `VACUUM ANALYZE cases, alerts, case_alerts, users`

type seedOptions struct {
	cases      int
	open       int
	analysts   int
	detections int
	hourly     int
	burst      int
}

type seedSummary struct {
	end        time.Time
	cases      int64
	open       int64
	inProgress int64
	closed     int64
	analysts   int64
	elapsed    time.Duration
}

type seedCounts struct {
	Cases      int64 `gorm:"column:cases"`
	Open       int64 `gorm:"column:open"`
	InProgress int64 `gorm:"column:in_progress"`
	Closed     int64 `gorm:"column:closed"`
	Analysts   int64 `gorm:"column:analysts"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("seed-cases", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprintln(stderr, usage) }

	options := seedOptions{}
	flags.IntVar(&options.cases, "cases", 250000, "number of cases")
	flags.IntVar(&options.open, "open", 5000, "number of open cases")
	flags.IntVar(&options.analysts, "analysts", 20, "number of analysts")
	flags.IntVar(&options.detections, "detections", 40, "number of detections")
	flags.IntVar(&options.hourly, "hourly", 100, "arrivals per normal hour")
	flags.IntVar(&options.burst, "burst", 1000, "arrivals in the daily burst hour")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return 2
	}
	if err := options.validate(); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}

	databaseURL := getenv("SIMPLE_SIEM_DATABASE_URL")
	if databaseURL == "" {
		_, _ = fmt.Fprintln(stderr, "missing SIMPLE_SIEM_DATABASE_URL")
		return 2
	}

	summary, err := seed(ctx, databaseURL, options)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout,
		"seeded %d cases (%d open, %d in progress, %d closed) and %d analysts in %s\n",
		summary.cases, summary.open, summary.inProgress, summary.closed, summary.analysts,
		summary.elapsed.Round(time.Millisecond))
	return 0
}

func (options seedOptions) validate() error {
	if options.cases <= 0 || options.open <= 0 || options.analysts <= 0 ||
		options.detections <= 0 || options.hourly <= 0 || options.burst <= 0 {
		return errors.New("--cases, --open, --analysts, --detections, --hourly, and --burst must be positive")
	}
	if options.open > options.cases {
		return errors.New("--open must not exceed --cases")
	}
	return nil
}

func seed(ctx context.Context, databaseURL string, options seedOptions) (seedSummary, error) {
	start := time.Now()
	end := start.UTC().Truncate(time.Minute)

	name, err := database.DatabaseName(databaseURL)
	if err != nil {
		return seedSummary{}, err
	}
	if !strings.HasSuffix(name, "_volume") {
		return seedSummary{}, fmt.Errorf(
			"refusing database %q: the volume seed writes only to a database whose name ends in _volume", name)
	}

	db, err := database.Open(ctx, config.Config{DatabaseURL: databaseURL})
	if err != nil {
		return seedSummary{}, err
	}
	sqlDatabase, err := db.DB()
	if err != nil {
		return seedSummary{}, fmt.Errorf("get database connection pool: %w", err)
	}
	defer func() { _ = sqlDatabase.Close() }()

	if _, err := database.Migrate(ctx, db); err != nil {
		return seedSummary{}, fmt.Errorf("migrate database: %w", err)
	}

	var hasCases bool
	if err := db.WithContext(ctx).Raw("SELECT EXISTS (SELECT 1 FROM cases)").Scan(&hasCases).Error; err != nil {
		return seedSummary{}, fmt.Errorf("check cases: %w", err)
	}
	if hasCases {
		return seedSummary{}, fmt.Errorf(
			"refusing database %q: cases already holds rows; make volume recreates it", name)
	}

	newestOpen := int64(options.open) * 4 / 5
	oldOpen := int64(options.open) - newestOpen
	stride := int64(1)
	if oldOpen > 0 {
		stride = (int64(options.cases) - newestOpen) / oldOpen
	}

	err = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(seedAnalystsSQL, int64(options.analysts)).Error; err != nil {
			return fmt.Errorf("insert analysts: %w", err)
		}
		if err := tx.Exec(seedAnalystRolesSQL, int64(options.analysts)).Error; err != nil {
			return fmt.Errorf("insert analyst roles: %w", err)
		}
		if err := tx.Exec(seedCasesSQL,
			int64(options.cases), newestOpen, oldOpen, stride, int64(options.analysts),
			int64(options.detections), int64(options.hourly), int64(options.burst), end,
		).Error; err != nil {
			return fmt.Errorf("insert cases: %w", err)
		}
		if err := tx.Exec(seedAlertsSQL).Error; err != nil {
			return fmt.Errorf("insert alerts: %w", err)
		}
		if err := tx.Exec(seedCaseAlertsSQL).Error; err != nil {
			return fmt.Errorf("insert case alerts: %w", err)
		}
		if err := tx.Exec(setCaseNumberSQL, int64(options.cases)).Error; err != nil {
			return fmt.Errorf("set case number sequence: %w", err)
		}
		return nil
	})
	if err != nil {
		return seedSummary{}, err
	}

	if err := db.WithContext(ctx).Exec(vacuumSQL).Error; err != nil {
		return seedSummary{}, fmt.Errorf("vacuum analyze: %w", err)
	}

	var counts seedCounts
	if err := db.WithContext(ctx).Raw(seedCountsSQL).Scan(&counts).Error; err != nil {
		return seedSummary{}, fmt.Errorf("read seeded counts: %w", err)
	}
	return seedSummary{
		end:        end,
		cases:      counts.Cases,
		open:       counts.Open,
		inProgress: counts.InProgress,
		closed:     counts.Closed,
		analysts:   counts.Analysts,
		elapsed:    time.Since(start),
	}, nil
}

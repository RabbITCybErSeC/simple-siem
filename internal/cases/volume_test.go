package cases

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

const (
	volumePublicURL         = "http://volume.test"
	volumeMaxCasesPerHour   = 50
	volumeMinimumCases      = 200_000
	volumeWarmupRuns        = 5
	volumeTimedRuns         = 50
	volumeBurstProposals    = 1_000
	volumeBurstDetections   = 40
	volumeListBudget        = 150 * time.Millisecond
	volumeCountsBudget      = 300 * time.Millisecond
	volumeHistogramBudget   = 300 * time.Millisecond
	volumeHistogram30Budget = 500 * time.Millisecond
	volumeApplyBudget       = 50 * time.Millisecond
)

// volumeShape is one case read the console sends, with its p95 budget. Every
// sample runs through one service because every read, counts included, queries
// PostgreSQL without a cache.
type volumeShape struct {
	name   string
	budget time.Duration
	call   func(ctx context.Context, service *Service) error
}

// volumeResult is one measured row of the budget table.
type volumeResult struct {
	name   string
	p95    time.Duration
	budget time.Duration
}

// caseIndexSize is one index of the cases table and its size.
type caseIndexSize struct {
	Name string `gorm:"column:name"`
	Size string `gorm:"column:size"`
}

// volumeQuery is the list query the measurement varies; the other parameters
// stay at the console's defaults.
type volumeQuery struct {
	statuses  []string
	scope     string
	from      string
	to        string
	timeField string
	sort      string
	query     string
}

// statementRecorder keeps the SQL of every statement run through it, with
// the bound values inlined, so the test can explain exactly what ran.
type statementRecorder struct {
	gormlogger.Interface
	statements []string
}

func (recorder *statementRecorder) Trace(ctx context.Context, begin time.Time, fc func() (string, int64), err error) {
	statement, _ := fc()
	recorder.statements = append(recorder.statements, statement)
}

func TestVolumeBudgets(t *testing.T) {
	databaseURL := os.Getenv("SIMPLE_SIEM_VOLUME_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set by make volume only")
	}
	if err := checkVolumeDatabaseName(databaseURL); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	volumeDatabase, err := database.Open(ctx, config.Config{DatabaseURL: databaseURL})
	if err != nil {
		t.Fatalf("open volume database: %v", err)
	}
	t.Cleanup(func() {
		if pool, err := volumeDatabase.DB(); err == nil {
			_ = pool.Close()
		}
	})

	var caseCount int64
	if err := volumeDatabase.WithContext(ctx).Raw("SELECT count(*) FROM cases").Scan(&caseCount).Error; err != nil {
		t.Fatalf("count cases: %v", err)
	}
	if caseCount < volumeMinimumCases {
		t.Fatalf("volume seed missing: %d cases, want at least %d", caseCount, volumeMinimumCases)
	}
	logCaseIndexSizes(t, ctx, volumeDatabase)

	now := time.Now()
	var mineActorID string
	err = volumeDatabase.WithContext(ctx).Raw(`
		SELECT assignee_user_id::text
		FROM cases
		WHERE status <> 'CLOSED' AND assignee_user_id IS NOT NULL
		GROUP BY 1
		ORDER BY count(*) DESC
		LIMIT 1`).Scan(&mineActorID).Error
	if err != nil {
		t.Fatalf("find the analyst with the most open cases: %v", err)
	}
	if mineActorID == "" {
		t.Fatal("no analyst holds an open case")
	}

	service := NewService(volumeDatabase, volumePublicURL, volumeMaxCasesPerHour)
	shapes := volumeReadShapes(t, ctx, service, now, mineActorID)

	results := make([]volumeResult, 0, len(shapes)*3+1)
	for _, shape := range shapes {
		shapeP95 := measureShape(t, ctx, service, shape)
		results = append(results, volumeResult{name: shape.name, p95: shapeP95, budget: shape.budget})
		explainShape(t, ctx, volumeDatabase, shape)
	}

	measureIndexBuilds(t, ctx, volumeDatabase, caseCount)
	burstP95 := measureAlertBurst(t, ctx, volumeDatabase, now)
	results = append(results, volumeResult{name: "alert apply burst", p95: burstP95, budget: volumeApplyBudget})

	// Active policy reads on the same data: one analyst with every tag and a
	// restricted reader whose grants cover only one of four tag combinations.
	activateVolumeAccess(t, ctx, volumeDatabase, mineActorID)
	for _, shape := range prefixVolumeShapes("active ", shapes) {
		shapeP95 := measureShape(t, ctx, service, shape)
		results = append(results, volumeResult{name: shape.name, p95: shapeP95, budget: shape.budget})
	}
	restrictedActorID := createRestrictedVolumeActor(t, ctx, volumeDatabase)
	restrictedShapes := volumeReadShapes(t, ctx, service, now, restrictedActorID)
	for _, shape := range prefixVolumeShapes("restricted active ", restrictedShapes) {
		shapeP95 := measureShape(t, ctx, service, shape)
		results = append(results, volumeResult{name: shape.name, p95: shapeP95, budget: shape.budget})
	}

	t.Logf("%-30s %10s %10s  %s", "shape", "p95", "budget", "result")
	for _, result := range results {
		milliseconds := float64(result.p95.Microseconds()) / 1000
		status := "ok"
		if result.p95 > result.budget {
			status = "MISS"
			t.Errorf("%s: p95 %.1f ms over budget %d ms", result.name, milliseconds, result.budget.Milliseconds())
		}
		t.Logf("%-30s %8.1f ms %8d ms  %s", result.name, milliseconds, result.budget.Milliseconds(), status)
	}
}

// TestVolumeGuardResolvesDbnameOverride pins the guard to libpq's resolved
// dbname: a decoy _volume path must not hide a non-volume target.
func TestVolumeGuardResolvesDbnameOverride(t *testing.T) {
	refused := []string{
		"postgres://user:pass@db.example:5432/decoy_volume?sslmode=disable&dbname=simple_siem",
		"postgres://user:pass@db.example:5432/simple_siem?sslmode=disable",
	}
	for _, databaseURL := range refused {
		if err := checkVolumeDatabaseName(databaseURL); err == nil {
			t.Errorf("checkVolumeDatabaseName(%q) accepted the URL", databaseURL)
		}
	}
	accepted := "postgres://user:pass@db.example:5432/simple_siem_volume?sslmode=disable"
	if err := checkVolumeDatabaseName(accepted); err != nil {
		t.Errorf("checkVolumeDatabaseName(%q): %v", accepted, err)
	}
}

// checkVolumeDatabaseName refuses a target whose resolved database name does
// not end in _volume.
func checkVolumeDatabaseName(databaseURL string) error {
	name, err := database.DatabaseName(databaseURL)
	if err != nil {
		return fmt.Errorf("parse volume database URL: %w", err)
	}
	if !strings.HasSuffix(name, "_volume") {
		return fmt.Errorf(
			"refusing database %q: the volume test reads only a database whose name ends in _volume", name)
	}
	return nil
}

// logCaseIndexSizes prints the size of every cases index, so each volume run
// records the write and disk cost the indexes carry.
func logCaseIndexSizes(t *testing.T, ctx context.Context, volumeDatabase *gorm.DB) {
	t.Helper()
	var sizes []caseIndexSize
	err := volumeDatabase.WithContext(ctx).Raw(`
		SELECT indexrelname AS name,
		       pg_size_pretty(pg_relation_size(indexrelid)) AS size
		FROM pg_stat_user_indexes
		WHERE relname = 'cases'
		ORDER BY 1`).Scan(&sizes).Error
	if err != nil {
		t.Fatalf("read case index sizes: %v", err)
	}
	for _, index := range sizes {
		t.Logf("index %s: %s", index.Name, index.Size)
	}
}

func prefixVolumeShapes(prefix string, shapes []volumeShape) []volumeShape {
	prefixed := make([]volumeShape, len(shapes))
	for index, shape := range shapes {
		shape.name = prefix + shape.name
		prefixed[index] = shape
	}
	return prefixed
}

func activateVolumeAccess(t *testing.T, ctx context.Context, database *gorm.DB, analystID string) {
	t.Helper()
	if err := database.WithContext(ctx).Exec(
		"UPDATE access_policy SET state = 'ACTIVE', revision = revision + 1, updated_at = now() WHERE id",
	).Error; err != nil {
		t.Fatalf("activate volume access policy: %v", err)
	}
	tags := []string{"identity", "hr", "general"}
	actions := []string{"case:read", "case:write", "case:close", "case:merge", "alert:read"}
	for _, tag := range tags {
		for _, action := range actions {
			if err := database.WithContext(ctx).Exec(`
				INSERT INTO access_grants (role_name, access_tag, permission)
				VALUES ('ANALYST', ?, ?)
				ON CONFLICT DO NOTHING`, tag, action).Error; err != nil {
				t.Fatalf("grant %s %s on volume data: %v", action, tag, err)
			}
		}
	}
	var roles int64
	if err := database.WithContext(ctx).Raw(`
		SELECT count(*) FROM user_roles
		WHERE user_id = ? AND role_name = 'ANALYST'`, analystID).Scan(&roles).Error; err != nil {
		t.Fatalf("check volume analyst role: %v", err)
	}
	if roles == 0 {
		t.Fatalf("volume actor %s is not an ANALYST", analystID)
	}
}

func createRestrictedVolumeActor(t *testing.T, ctx context.Context, database *gorm.DB) string {
	t.Helper()
	if err := database.WithContext(ctx).Exec(`
		INSERT INTO access_grants (role_name, access_tag, permission)
		VALUES ('READ_ONLY', 'identity', 'case:read'),
		       ('READ_ONLY', 'identity', 'alert:read')
		ON CONFLICT DO NOTHING`).Error; err != nil {
		t.Fatalf("grant restricted volume reader: %v", err)
	}
	var userID string
	if err := database.WithContext(ctx).Raw(`
		INSERT INTO users (email, display_name, status)
		VALUES ('restricted-volume@example.com', 'Restricted Volume Reader', 'ACTIVE')
		RETURNING id::text AS id`).Scan(&userID).Error; err != nil {
		t.Fatalf("create restricted volume reader: %v", err)
	}
	if err := database.WithContext(ctx).Exec(
		"INSERT INTO user_roles (user_id, role_name) VALUES (?, 'READ_ONLY')", userID,
	).Error; err != nil {
		t.Fatalf("assign restricted volume role: %v", err)
	}
	return userID
}

// volumeReadShapes builds every list, counts, and histogram shape the console
// sends.
func volumeReadShapes(
	t *testing.T, ctx context.Context, service *Service,
	now time.Time, actorID string,
) []volumeShape {
	t.Helper()

	list := func(name string, filter ListFilter) volumeShape {
		return volumeShape{
			name:   name,
			budget: volumeListBudget,
			call: func(ctx context.Context, service *Service) error {
				_, err := service.List(ctx, actorID, filter)
				return err
			},
		}
	}
	counts := func(name string, filter ListFilter, status string) volumeShape {
		return volumeShape{
			name:   name,
			budget: volumeCountsBudget,
			call: func(ctx context.Context, service *Service) error {
				_, err := service.Counts(ctx, actorID, filter, status)
				return err
			},
		}
	}
	histogram := func(name string, filter ListFilter, budget time.Duration) volumeShape {
		return volumeShape{
			name:   name,
			budget: budget,
			call: func(ctx context.Context, service *Service) error {
				_, err := service.Histogram(ctx, actorID, filter)
				return err
			},
		}
	}
	nextCursor := func(filter ListFilter) string {
		page, err := service.List(ctx, actorID, filter)
		if err != nil {
			t.Fatalf("list the first page: %v", err)
		}
		if page.NextCursor == nil {
			t.Fatal("the first page has no next cursor")
		}
		return *page.NextCursor
	}

	openAll := newVolumeFilter(t, now, volumeQuery{
		statuses: []string{StatusOpen}, scope: ScopeAll, sort: SortCreatedAtAsc,
	})
	openMine := openAll
	openMine.Scope = ScopeMine
	openUnassigned := openAll
	openUnassigned.Scope = ScopeUnassigned
	openAllPageTwo := openAll
	openAllPageTwo.Cursor = nextCursor(openAll)

	all24h := newVolumeFilter(t, now, volumeQuery{
		from: "now-24h", to: "now", sort: SortLastEventAtDesc,
	})
	all24hPageTwo := all24h
	all24hPageTwo.Cursor = nextCursor(all24h)

	all30d := newVolumeFilter(t, now, volumeQuery{
		from: "now-30d", sort: SortLastEventAtDesc,
	})
	titleSearch := all30d
	titleSearch.Query = "Seed case 12"
	numberSearch := all30d
	numberSearch.Query = "125000"

	return []volumeShape{
		list("list open all", openAll),
		list("list open mine", openMine),
		list("list open unassigned", openUnassigned),
		list("list open all page 2", openAllPageTwo),
		list("list in progress", newVolumeFilter(t, now, volumeQuery{
			statuses: []string{StatusInProgress}, scope: ScopeAll, sort: SortLastEventAtDesc,
		})),
		list("list closed 7d last event", newVolumeFilter(t, now, volumeQuery{
			statuses: []string{StatusClosed}, from: "now-7d", to: "now",
			timeField: TimeFieldLastEventAt, sort: SortLastEventAtDesc,
		})),
		list("list closed 7d closed at", newVolumeFilter(t, now, volumeQuery{
			statuses: []string{StatusClosed}, from: "now-7d", to: "now",
			timeField: TimeFieldClosedAt, sort: SortLastEventAtDesc,
		})),
		list("list all 24h", all24h),
		list("list all 24h page 2", all24hPageTwo),
		list("list all 30d", all30d),
		list("list search title", titleSearch),
		list("list search number", numberSearch),
		counts("counts open tab", newVolumeFilter(t, now, volumeQuery{
			from: "now-24h", to: "now",
		}), StatusOpen),
		counts("counts closed tab 7d", newVolumeFilter(t, now, volumeQuery{
			from: "now-7d", to: "now", timeField: TimeFieldLastEventAt,
		}), StatusClosed),
		histogram("histogram all 24h", newVolumeFilter(t, now, volumeQuery{
			from: "now-24h", to: "now",
		}), volumeHistogramBudget),
		histogram("histogram all 7d", newVolumeFilter(t, now, volumeQuery{
			from: "now-7d", to: "now",
		}), volumeHistogramBudget),
		histogram("histogram all 30d", newVolumeFilter(t, now, volumeQuery{
			from: "now-30d", to: "now",
		}), volumeHistogram30Budget),
		histogram("histogram closed 7d closed at", newVolumeFilter(t, now, volumeQuery{
			statuses: []string{StatusClosed}, from: "now-7d", to: "now",
			timeField: TimeFieldClosedAt,
		}), volumeHistogramBudget),
	}
}

// newVolumeFilter builds the list filter the API handler builds from the
// console's query: relative times resolve against one now and the limit is
// present rather than defaulted.
func newVolumeFilter(t *testing.T, now time.Time, query volumeQuery) ListFilter {
	t.Helper()
	limit := DefaultListLimit
	filter := ListFilter{
		Statuses:  query.statuses,
		Scope:     query.scope,
		Query:     query.query,
		TimeField: query.timeField,
		Sort:      query.sort,
		Limit:     &limit,
	}
	if query.from != "" {
		filter.FromExpression = query.from
		from, err := paging.ParseTime(query.from, now)
		if err != nil {
			t.Fatalf("parse from %q: %v", query.from, err)
		}
		filter.From = &from
	}
	if query.to != "" {
		filter.ToExpression = query.to
		to, err := paging.ParseTime(query.to, now)
		if err != nil {
			t.Fatalf("parse to %q: %v", query.to, err)
		}
		filter.To = &to
	}
	return filter
}

// measureShape runs five warm-up calls, then fifty timed calls, and returns
// the nearest-rank p95. Any service error fails the test.
func measureShape(t *testing.T, ctx context.Context, service *Service, shape volumeShape) time.Duration {
	t.Helper()
	for range volumeWarmupRuns {
		if err := shape.call(ctx, service); err != nil {
			t.Fatalf("%s warm-up: %v", shape.name, err)
		}
	}
	durations := make([]time.Duration, 0, volumeTimedRuns)
	for range volumeTimedRuns {
		start := time.Now()
		err := shape.call(ctx, service)
		durations = append(durations, time.Since(start))
		if err != nil {
			t.Fatalf("%s: %v", shape.name, err)
		}
	}
	return p95(durations)
}

// p95 returns the nearest-rank p95 of samples: ceil(0.95*n)-1 after sorting.
func p95(samples []time.Duration) time.Duration {
	slices.Sort(samples)
	return samples[int(math.Ceil(0.95*float64(len(samples))))-1]
}

// explainShape runs the shape once through a recording logger and logs
// EXPLAIN (ANALYZE, BUFFERS) for every statement it captured.
func explainShape(t *testing.T, ctx context.Context, volumeDatabase *gorm.DB, shape volumeShape) {
	t.Helper()
	recorder := &statementRecorder{Interface: gormlogger.Discard}
	recording := volumeDatabase.Session(&gorm.Session{Logger: recorder})
	service := NewService(recording, volumePublicURL, volumeMaxCasesPerHour)
	if err := shape.call(ctx, service); err != nil {
		t.Fatalf("%s plan run: %v", shape.name, err)
	}
	for _, statement := range recorder.statements {
		plan, err := explainStatement(ctx, volumeDatabase, statement)
		if err != nil {
			t.Fatalf("%s: explain: %v", shape.name, err)
		}
		t.Logf("%s plan:\n%s", shape.name, plan)
	}
}

// explainStatement returns the analyzed plan of one statement, in UTC so the
// zone-less time literals GORM inlined name the instants the service queried.
func explainStatement(ctx context.Context, volumeDatabase *gorm.DB, statement string) (string, error) {
	var plan strings.Builder
	err := volumeDatabase.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL TIME ZONE 'UTC'").Error; err != nil {
			return err
		}
		rows, err := tx.Raw("EXPLAIN (ANALYZE, BUFFERS) " + statement).Rows()
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				return err
			}
			plan.WriteString(line)
			plan.WriteString("\n")
		}
		return rows.Err()
	})
	return plan.String(), err
}

// measureIndexBuilds builds every new cases index under a temporary name in a
// transaction it rolls back, and logs the time each build took.
func measureIndexBuilds(t *testing.T, ctx context.Context, volumeDatabase *gorm.DB, caseCount int64) {
	t.Helper()
	builds := []struct {
		name       string
		temporary  string
		definition string
	}{
		{
			name: "cases_open_created_idx", temporary: "cases_open_created_timing_idx",
			definition: "ON cases (created_at, id) WHERE status IN ('OPEN', 'IN_PROGRESS')",
		},
		{
			name: "cases_open_last_event_idx", temporary: "cases_open_last_event_timing_idx",
			definition: "ON cases (last_event_at DESC, id DESC) WHERE status IN ('OPEN', 'IN_PROGRESS')",
		},
		{
			name: "cases_closed_at_idx", temporary: "cases_closed_at_timing_idx",
			definition: "ON cases (closed_at DESC, id DESC) WHERE status = 'CLOSED'",
		},
	}
	rollback := errors.New("roll back the timing index")
	for _, build := range builds {
		start := time.Now()
		err := volumeDatabase.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec("CREATE INDEX " + build.temporary + " " + build.definition).Error; err != nil {
				return err
			}
			return rollback
		})
		if !errors.Is(err, rollback) {
			t.Fatalf("time %s build: %v", build.name, err)
		}
		t.Logf("index build %s: %.1f ms on %d cases",
			build.name, float64(time.Since(start).Microseconds())/1000, caseCount)
	}
}

// measureAlertBurst enables every detection, applies one thousand proposals in
// their own transactions, checks no detection left ENABLED, and returns the
// p95 of one apply and commit.
func measureAlertBurst(t *testing.T, ctx context.Context, volumeDatabase *gorm.DB, now time.Time) time.Duration {
	t.Helper()
	runIDs := make([]string, volumeBurstDetections)
	for detection := range volumeBurstDetections {
		detectionID := fmt.Sprintf("detection-%d", detection)
		runIDs[detection] = insertDetectionRun(t, volumeDatabase, detectionID)
		ensureEnabledRuntime(t, volumeDatabase, detectionID)
	}

	writer := &alerts.Service{Hooks: NewService(volumeDatabase, volumePublicURL, volumeMaxCasesPerHour)}
	policy := alerts.Policy{
		Mode:           alerts.ModeMerge,
		CoalesceWindow: 15 * time.Minute,
		MaxAlertSpan:   time.Hour,
	}

	durations := make([]time.Duration, 0, volumeBurstProposals)
	for index := range volumeBurstProposals {
		detection := index % volumeBurstDetections
		proposal := alertProposal(
			runIDs[detection],
			fmt.Sprintf("detection-%d", detection),
			fmt.Sprintf("burst-%d", index),
			fmt.Sprintf("burst-document-%d", index),
			now.Add(-time.Duration(index)*time.Second),
		)
		start := time.Now()
		err := volumeDatabase.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			_, applyErr := writer.Apply(ctx, tx, policy, proposal)
			return applyErr
		})
		durations = append(durations, time.Since(start))
		if err != nil {
			t.Fatalf("apply burst proposal %d: %v", index, err)
		}
	}
	burstP95 := p95(durations)
	for detection := range volumeBurstDetections {
		detectionID := fmt.Sprintf("detection-%d", detection)
		runtime := loadDetectionRuntime(t, volumeDatabase, detectionID)
		if runtime.Status == string(alerts.RuntimeStatusShadow) {
			t.Errorf("%s tripped the case-rate guardrail during the burst", detectionID)
		}
	}
	return burstP95
}

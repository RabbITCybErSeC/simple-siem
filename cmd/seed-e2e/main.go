package main

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/cases"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"gorm.io/gorm"
)

const (
	databaseURLVariable = "SIMPLE_SIEM_DATABASE_URL"
	databaseNamePattern = `^simple_siem_e2e(_[a-z0-9]+)?$`

	seedPipelineID     = "e2e-seed"
	e2eFetcherInstance = "e2e-seed"
	e2eSourceIndex     = "e2e"

	corpusRetention     = 45 * 24 * time.Hour
	corpusSpan          = 30 * 24 * time.Hour
	expiredEventAge     = 40 * 24 * time.Hour
	expiredAfterSeed    = 10 * 24 * time.Hour
	eventEdgeMargin     = 15 * time.Minute
	eventFutureMargin   = 2 * time.Minute
	maxSeedCasesPerHour = 10000
	longEvidenceRunes   = 400

	// markupUserID is the subject of the markup purpose: the console must
	// render it as text.
	markupUserID = "<img src=x onerror=alert(1)>"

	usage = `usage: seed-e2e <command> [flags]

commands:
  corpus             seed one part of the end-to-end corpus
  add                add one case during a test
  login-match        seed a scheduled login detection match
  detection-state    set a detection fixture state
  detection-history  add bounded login detection run history
  detection-rewind   move the latest scheduled login run back for a due window
  scope-fixture      manage the test-only scoped access fixture`

	corpusUsage           = "usage: seed-e2e corpus --part <unassigned|rotated|alice> [--seed <n>] [--now <RFC3339>]"
	addUsage              = "usage: seed-e2e add --title <text> --severity <LOW|MEDIUM|HIGH>"
	loginMatchUsage       = "usage: seed-e2e login-match [--now <RFC3339>]"
	detectionStateUsage   = "usage: seed-e2e detection-state --state <failed|disabled>"
	detectionHistoryUsage = "usage: seed-e2e detection-history --count <1-100>"
	detectionRewindUsage  = "usage: seed-e2e detection-rewind [--minutes <1-60>]"
)

var (
	// ErrWrongPartOrder refuses a corpus part whose predecessors are missing
	// or whose database already holds the part's cases.
	ErrWrongPartOrder = errors.New("corpus parts ran out of order")

	e2eDatabaseName = regexp.MustCompile(databaseNamePattern)

	incidentSeverities = []detection.Severity{
		detection.SeverityLow, detection.SeverityMedium, detection.SeverityHigh,
	}

	// rangeEdgeExpressions mirrors the console time picker's "Commonly used"
	// presets (web/src/features/cases/timeRange.ts): a seed event must stay
	// clear of every edge so a slow run cannot move a case across it.
	rangeEdgeExpressions = []string{
		"now-15m", "now-1h", "now-4h", "now-24h",
		"now-7d", "now-30d", "now/d", "now/w",
	}
)

// seedCommand is the work one subcommand runs once the database is open.
type seedCommand func(ctx context.Context, settings config.Config, databaseConnection *gorm.DB,
	logger *slog.Logger) (any, error)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// run dispatches one subcommand and returns the process exit status.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "corpus":
		return runCorpus(ctx, args[1:], getenv, stdout, stderr)
	case "add":
		return runAdd(ctx, args[1:], getenv, stdout, stderr)
	case "login-match":
		return runLoginMatch(ctx, args[1:], getenv, stdout, stderr)
	case "detection-state":
		return runDetectionState(ctx, args[1:], getenv, stdout, stderr)
	case "detection-history":
		return runDetectionHistory(ctx, args[1:], getenv, stdout, stderr)
	case "detection-rewind":
		return runDetectionRewind(ctx, args[1:], getenv, stdout, stderr)
	case "scope-fixture":
		return runScopeFixture(ctx, args[1:], getenv, stdout, stderr)
	default:
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
}

func runCorpus(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags := newFlagSet("corpus", stderr, corpusUsage)
	part := flags.String("part", "", "corpus part: unassigned, rotated or alice")
	seed := flags.Int64("seed", 1, "dataset seed")
	nowValue := flags.String("now", "", "RFC 3339 start time (default now truncated to the second)")
	if status, done := parseFlags(flags, args); done {
		return status
	}
	if !isPart(*part) {
		flags.Usage()
		return 2
	}

	now, ok := parseNow(*nowValue, stderr)
	if !ok {
		return 2
	}

	return runSeedCommand(ctx, getenv, stdout, stderr, func(ctx context.Context, settings config.Config,
		databaseConnection *gorm.DB, logger *slog.Logger) (any, error) {
		manifest, err := seedCorpus(ctx, databaseConnection, settings.PublicURL, *part, *seed, now, logger)
		return manifest, err
	})
}

func parseNow(value string, stderr io.Writer) (time.Time, bool) {
	now := time.Now().UTC().Truncate(time.Second)
	if value == "" {
		return now, true
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid --now %q: %v\n", value, err)
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func runAdd(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	flags := newFlagSet("add", stderr, addUsage)
	titleValue := flags.String("title", "", "case title")
	severityValue := flags.String("severity", "", "LOW, MEDIUM or HIGH")
	if status, done := parseFlags(flags, args); done {
		return status
	}
	title := strings.TrimSpace(*titleValue)
	if title == "" || !isSeverity(*severityValue) {
		flags.Usage()
		return 2
	}

	return runSeedCommand(ctx, getenv, stdout, stderr, func(ctx context.Context, settings config.Config,
		databaseConnection *gorm.DB, logger *slog.Logger) (any, error) {
		reference, err := seedCase(ctx, databaseConnection, settings.PublicURL, title,
			detection.Severity(*severityValue), time.Now().UTC().Truncate(time.Second), logger)
		return reference, err
	})
}

func runLoginMatch(ctx context.Context, args []string, getenv func(string) string,
	stdout, stderr io.Writer) int {
	flags := newFlagSet("login-match", stderr, loginMatchUsage)
	nowValue := flags.String("now", "", "RFC 3339 start time (default now truncated to the second)")
	if status, done := parseFlags(flags, args); done {
		return status
	}
	now, ok := parseNow(*nowValue, stderr)
	if !ok {
		return 2
	}
	return runSeedCommand(ctx, getenv, stdout, stderr, func(ctx context.Context, settings config.Config,
		databaseConnection *gorm.DB, logger *slog.Logger) (any, error) {
		return seedLoginMatch(ctx, databaseConnection, settings.PublicURL, now, logger)
	})
}

func runDetectionState(ctx context.Context, args []string, getenv func(string) string,
	stdout, stderr io.Writer) int {
	flags := newFlagSet("detection-state", stderr, detectionStateUsage)
	state := flags.String("state", "", "failed or disabled")
	if status, done := parseFlags(flags, args); done {
		return status
	}
	if *state != "failed" && *state != "disabled" {
		flags.Usage()
		return 2
	}
	return runSeedCommand(ctx, getenv, stdout, stderr, func(ctx context.Context, _ config.Config,
		databaseConnection *gorm.DB, _ *slog.Logger) (any, error) {
		if err := setDetectionState(ctx, databaseConnection, *state); err != nil {
			return nil, err
		}
		return map[string]string{"state": *state}, nil
	})
}

func runDetectionHistory(ctx context.Context, args []string, getenv func(string) string,
	stdout, stderr io.Writer) int {
	flags := newFlagSet("detection-history", stderr, detectionHistoryUsage)
	count := flags.Int("count", 0, "number of manual login runs to add")
	if status, done := parseFlags(flags, args); done {
		return status
	}
	if *count < 1 || *count > 100 {
		flags.Usage()
		return 2
	}
	return runSeedCommand(ctx, getenv, stdout, stderr, func(ctx context.Context, _ config.Config,
		databaseConnection *gorm.DB, _ *slog.Logger) (any, error) {
		return seedDetectionHistory(ctx, databaseConnection, *count)
	})
}

func runDetectionRewind(ctx context.Context, args []string, getenv func(string) string,
	stdout, stderr io.Writer) int {
	flags := newFlagSet("detection-rewind", stderr, detectionRewindUsage)
	minutes := flags.Int("minutes", 10, "minutes to move the latest scheduled run back")
	if status, done := parseFlags(flags, args); done {
		return status
	}
	if *minutes < 1 || *minutes > 60 {
		flags.Usage()
		return 2
	}
	return runSeedCommand(ctx, getenv, stdout, stderr, func(ctx context.Context, _ config.Config,
		databaseConnection *gorm.DB, _ *slog.Logger) (any, error) {
		return seedDetectionRewind(ctx, databaseConnection, *minutes)
	})
}

// runSeedCommand runs the shared tail of both subcommands: the name guard, the
// database, the seeding step, and the JSON result.
func runSeedCommand(ctx context.Context, getenv func(string) string, stdout, stderr io.Writer,
	command seedCommand) int {
	if status := checkDatabaseName(getenv, stderr); status != 0 {
		return status
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	settings, databaseConnection, err := openSeedDatabase(ctx, getenv, logger)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	defer closeDatabase(databaseConnection, logger)

	result, err := command(ctx, settings, databaseConnection, logger)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	return writeJSONLine(stdout, stderr, result)
}

// checkDatabaseName refuses, before any connection, a database that is not one
// of the end-to-end databases. It prints the accepted pattern, never the URL.
func checkDatabaseName(getenv func(string) string, stderr io.Writer) int {
	name, err := database.DatabaseName(getenv(databaseURLVariable))
	if err == nil && e2eDatabaseName.MatchString(name) {
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "refusing %s: database %q does not match %s\n",
		databaseURLVariable, name, databaseNamePattern)
	return 2
}

// openSeedDatabase opens and checks the schema exactly as the server does. It
// never migrates: the e2e target owns the database's migrations.
func openSeedDatabase(ctx context.Context, getenv func(string) string, logger *slog.Logger) (config.Config, *gorm.DB, error) {
	settings, err := config.Load(getenv)
	if err != nil {
		return config.Config{}, nil, err
	}
	databaseConnection, err := database.Open(ctx, settings)
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("open database: %w", err)
	}
	if err := database.CheckSchema(ctx, databaseConnection); err != nil {
		closeDatabase(databaseConnection, logger)
		return config.Config{}, nil, fmt.Errorf("check database schema: %w", err)
	}
	return settings, databaseConnection, nil
}

func closeDatabase(databaseConnection *gorm.DB, logger *slog.Logger) {
	sqlDatabase, err := databaseConnection.DB()
	if err != nil {
		logger.Error("get database connection pool", "error", err)
		return
	}
	if err := sqlDatabase.Close(); err != nil {
		logger.Error("close database connection pool", "error", err)
	}
}

// seedCorpus writes one part of the corpus, runs every window that part holds
// through the real detection runner, and returns that part's manifest.
func seedCorpus(ctx context.Context, databaseConnection *gorm.DB, publicURL, part string,
	seed int64, now time.Time, logger *slog.Logger) (Manifest, error) {
	if err := checkPartCases(ctx, databaseConnection, part); err != nil {
		return Manifest{}, err
	}

	incidents, err := buildCorpus(seed, now)
	if err != nil {
		return Manifest{}, err
	}
	selected := selectPart(incidents, part)
	registry, registrations, err := seedRegistry()
	if err != nil {
		return Manifest{}, fmt.Errorf("validate the seed detections: %w", err)
	}

	store := dataset.NewPostgresStore(databaseConnection)
	runID := fmt.Sprintf("%s-%d", seedPipelineID, seed)
	records := buildIncidentRecords(selected, runID)
	for _, name := range []string{e2eDatasetName, e2eExpiringDatasetName} {
		if len(records[name]) == 0 {
			continue
		}
		if err := writeSeedEvents(ctx, databaseConnection, store, name, runID, records[name], now); err != nil {
			return Manifest{}, err
		}
	}

	if err := runIncidentWindows(ctx, databaseConnection, store, registry, registrations,
		publicURL, selected, true, logger); err != nil {
		return Manifest{}, err
	}
	if len(records[e2eExpiringDatasetName]) > 0 {
		if err := expireSeedDataset(ctx, databaseConnection, store, e2eExpiringDatasetName,
			now.Add(expiredAfterSeed)); err != nil {
			return Manifest{}, err
		}
	}
	return readCorpusManifest(ctx, databaseConnection, selected, part, seed, now)
}

// seedCase writes one event through a batch of its own and runs the first seed
// detection over the window that holds it.
func seedCase(ctx context.Context, databaseConnection *gorm.DB, publicURL, title string,
	severity detection.Severity, now time.Time, logger *slog.Logger) (CaseRef, error) {
	now = now.UTC().Truncate(time.Second)
	item, err := addIncident(title, severity, now)
	if err != nil {
		return CaseRef{}, err
	}
	registry, registrations, err := seedRegistry()
	if err != nil {
		return CaseRef{}, fmt.Errorf("validate the seed detections: %w", err)
	}

	store := dataset.NewPostgresStore(databaseConnection)
	if err := writeAddEvents(ctx, databaseConnection, store, []incident{item}, now); err != nil {
		return CaseRef{}, err
	}
	if err := runIncidentWindows(ctx, databaseConnection, store, registry, registrations,
		publicURL, []incident{item}, false, logger); err != nil {
		return CaseRef{}, err
	}
	return readAddedCase(ctx, databaseConnection, item.ID)
}

// addIncident places one add event inside a window that ends before the
// database clock, so the run never asks for a future window.
func addIncident(title string, severity detection.Severity, now time.Time) (incident, error) {
	marker, err := addMarker()
	if err != nil {
		return incident{}, err
	}
	windowEnd := now.Add(-eventFutureMargin).Truncate(time.Second)
	return incident{
		ID:          marker,
		Purpose:     "add",
		Part:        "add",
		Title:       title,
		Severity:    severity,
		DetectionID: seedDetections[0].ID,
		EventCount:  1,
		WindowStart: windowEnd.Add(-time.Hour),
		Events:      []time.Time{windowEnd.Add(-time.Minute)},
	}, nil
}

// writeAddEvents writes the add events before any of their windows runs.
func writeAddEvents(ctx context.Context, databaseConnection *gorm.DB, store dataset.Store,
	items []incident, watermark time.Time) error {
	runID := seedPipelineID + "-add"
	records := buildIncidentRecords(items, runID)
	return writeSeedEvents(ctx, databaseConnection, store, e2eDatasetName, runID,
		records[e2eDatasetName], watermark)
}

// readAddedCase finds the case created for one add marker.
func readAddedCase(ctx context.Context, databaseConnection *gorm.DB, marker string) (CaseRef, error) {
	rows, err := readSeededCases(ctx, databaseConnection, []string{marker})
	if err != nil {
		return CaseRef{}, err
	}
	if len(rows) != 1 {
		return CaseRef{}, fmt.Errorf("found %d cases for incident %q, want 1", len(rows), marker)
	}
	return CaseRef{Number: rows[0].CaseNumber, ID: rows[0].ID}, nil
}

// addMarker returns an incident marker that no other process shares, so two
// `add` runs in one second both create a case.
func addMarker() (string, error) {
	random := make([]byte, 8)
	if _, err := cryptorand.Read(random); err != nil {
		return "", fmt.Errorf("generate the add marker: %w", err)
	}
	return "add-" + hex.EncodeToString(random), nil
}

// checkPartCases refuses a part whose predecessors are incomplete or whose
// database already holds the part's cases. The unassigned part also needs an
// empty database, not merely no unassigned markers.
func checkPartCases(ctx context.Context, databaseConnection *gorm.DB, part string) error {
	if part == partUnassigned {
		var cases int64
		if err := databaseConnection.WithContext(ctx).
			Raw("SELECT count(*) FROM cases").Scan(&cases).Error; err != nil {
			return fmt.Errorf("count cases: %w", err)
		}
		if cases > 0 {
			return fmt.Errorf("%w: --part unassigned needs an empty database", ErrWrongPartOrder)
		}
	}

	rows, err := readSeededCases(ctx, databaseConnection, nil)
	if err != nil {
		return err
	}
	present := make(map[string]bool, len(rows))
	for _, row := range rows {
		present[row.IncidentID] = true
	}

	for _, candidate := range partOrder {
		markers := partMarkers(candidate)
		if candidate == part {
			for _, marker := range markers {
				if !present[marker] {
					continue
				}
				return fmt.Errorf("%w: --part %s already ran", ErrWrongPartOrder, part)
			}
			return nil
		}
		for _, marker := range markers {
			if !present[marker] {
				return fmt.Errorf("%w: run --part %s first (missing incident %q)",
					ErrWrongPartOrder, candidate, marker)
			}
		}
	}
	return nil
}

// partMarkers lists the incident ids one part writes.
func partMarkers(part string) []string {
	var markers []string
	for _, purpose := range purposeTable {
		if purpose.Part != part {
			continue
		}
		for index := 1; index <= purpose.Cases; index++ {
			markers = append(markers, fmt.Sprintf("%s-%d", purpose.Name, index))
		}
	}
	return markers
}

func isPart(value string) bool {
	return slices.Contains(partOrder, value)
}

// selectPart filters the generated incidents down to one part.
func selectPart(incidents []incident, part string) []incident {
	selected := make([]incident, 0, len(incidents))
	for _, item := range incidents {
		if item.Part == part {
			selected = append(selected, item)
		}
	}
	return selected
}

// runStoreTransaction runs one store call in its own transaction and names
// the dataset and action when it fails.
func runStoreTransaction(ctx context.Context, databaseConnection *gorm.DB, datasetName, action string,
	call func(context.Context, *gorm.DB) error) error {
	err := databaseConnection.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		return call(ctx, transaction)
	})
	if err != nil {
		return fmt.Errorf("%s the seed dataset %q: %w", action, datasetName, err)
	}
	return nil
}

// writeSeedEvents registers the dataset and writes one batch of its events.
func writeSeedEvents(ctx context.Context, databaseConnection *gorm.DB, store dataset.Store,
	datasetName, runID string, records []dataset.Record, watermark time.Time) error {
	err := runStoreTransaction(ctx, databaseConnection, datasetName, "register",
		func(ctx context.Context, transaction *gorm.DB) error {
			return store.RegisterDataset(ctx, transaction, dataset.Dataset{
				Name:            datasetName,
				PipelineID:      seedPipelineID,
				Retention:       corpusRetention,
				AllowedLateness: 0,
			})
		})
	if err != nil {
		return err
	}
	return runStoreTransaction(ctx, databaseConnection, datasetName, "write",
		func(ctx context.Context, transaction *gorm.DB) error {
			return store.WriteBatch(ctx, transaction, datasetName, dataset.Batch{
				RunID:          runID,
				Records:        records,
				FetchWatermark: watermark,
			})
		})
}

// expireSeedDataset drops the day partitions a later time has aged out.
func expireSeedDataset(ctx context.Context, databaseConnection *gorm.DB, store dataset.Store,
	datasetName string, at time.Time) error {
	return runStoreTransaction(ctx, databaseConnection, datasetName, "expire",
		func(ctx context.Context, transaction *gorm.DB) error {
			_, err := store.Expire(ctx, transaction, datasetName, at)
			return err
		})
}

func newSeedRunner(databaseConnection *gorm.DB, store dataset.Store, registry detection.Registry,
	publicURL string, logger *slog.Logger) *detection.Runner {
	return &detection.Runner{
		Database: databaseConnection,
		Store:    store,
		Registry: registry,
		Logger:   logger,
		Alerts: &alerts.Service{
			Hooks: cases.NewService(databaseConnection, publicURL, maxSeedCasesPerHour),
		},
	}
}

// runIncidentWindows runs one window per detection and window that holds seed
// incidents. The registrations are compiled once by seedRegistry and keyed by
// manifest ID. With expectAlerts it refuses any run that did not create exactly
// those cases; the add path turns that off because another add in the same
// window may create its own alert, and the caller finds its case by marker.
func runIncidentWindows(ctx context.Context, databaseConnection *gorm.DB, store dataset.Store,
	registry detection.Registry, registrations map[string]detection.Registration,
	publicURL string, selected []incident, expectAlerts bool, logger *slog.Logger) error {
	windows := make(map[corpusWindowKey][]incident)
	for _, item := range selected {
		key := corpusWindowKey{DetectionID: item.DetectionID, Start: item.WindowStart}
		windows[key] = append(windows[key], item)
	}
	order := make([]corpusWindowKey, 0, len(windows))
	for key := range windows {
		order = append(order, key)
	}
	slices.SortFunc(order, func(left, right corpusWindowKey) int {
		if comparison := left.Start.Compare(right.Start); comparison != 0 {
			return comparison
		}
		return cmp.Compare(left.DetectionID, right.DetectionID)
	})

	runner := newSeedRunner(databaseConnection, store, registry, publicURL, logger)
	for _, key := range order {
		registration, known := registrations[key.DetectionID]
		if !known {
			return fmt.Errorf("no seed registration for detection %q", key.DetectionID)
		}
		windowEnd := key.Start.Add(time.Hour)
		result, err := runner.RunWindow(ctx, registration, windowEnd, detection.RunOptions{})
		if err != nil {
			return fmt.Errorf("run %s window %s: %w", key.DetectionID, formatInstant(windowEnd), err)
		}
		if result.Status != detection.RunStatusOK {
			return fmt.Errorf("run %s window %s: status %s: %s",
				key.DetectionID, formatInstant(windowEnd), result.Status, result.Error)
		}
		if expected := len(windows[key]); expectAlerts && result.AlertsCreated != expected {
			return fmt.Errorf("run %s window %s: created %d alerts, want %d",
				key.DetectionID, formatInstant(windowEnd), result.AlertsCreated, expected)
		}
	}
	return nil
}

// readCorpusManifest maps the selected incidents back to the cases their
// alerts created.
func readCorpusManifest(ctx context.Context, databaseConnection *gorm.DB, selected []incident,
	part string, seed int64, now time.Time) (Manifest, error) {
	markers := make([]string, len(selected))
	for index, item := range selected {
		markers[index] = item.ID
	}
	rows, err := readSeededCases(ctx, databaseConnection, markers)
	if err != nil {
		return Manifest{}, err
	}
	byIncident := make(map[string]seededCaseRow, len(rows))
	for _, row := range rows {
		if _, duplicate := byIncident[row.IncidentID]; duplicate {
			return Manifest{}, fmt.Errorf("incident %q has more than one case", row.IncidentID)
		}
		byIncident[row.IncidentID] = row
	}

	manifest := Manifest{
		Part:      part,
		Seed:      seed,
		StartedAt: now,
		Purposes:  make(map[string]PurposeManifest),
	}
	selectedPurposes := make(map[string]bool)
	for _, item := range selected {
		selectedPurposes[item.Purpose] = true
	}
	for _, purpose := range purposeTable {
		if !selectedPurposes[purpose.Name] {
			continue
		}
		manifest.Purposes[purpose.Name] = PurposeManifest{
			TargetStatus: purpose.Status,
		}
	}
	for _, item := range selected {
		row, known := byIncident[item.ID]
		if !known {
			return Manifest{}, fmt.Errorf("no case found for incident %q", item.ID)
		}
		purpose := manifest.Purposes[item.Purpose]
		purpose.Cases = append(purpose.Cases, CaseEntry{
			Number:      row.CaseNumber,
			ID:          row.ID,
			AssigneeID:  row.AssigneeID,
			Severity:    row.Severity,
			Title:       row.Title,
			Status:      row.Status,
			LastEventAt: row.LastEventAt,
		})
		manifest.Purposes[item.Purpose] = purpose
	}
	for name, purpose := range manifest.Purposes {
		slices.SortFunc(purpose.Cases, func(left, right CaseEntry) int {
			return cmp.Compare(left.Number, right.Number)
		})
		manifest.Purposes[name] = purpose
	}
	return manifest, nil
}

// readSeededCases reads cases through their alert, which carries the incident
// marker in its identity. A nil markers means every case.
func readSeededCases(ctx context.Context, databaseConnection *gorm.DB,
	markers []string) ([]seededCaseRow, error) {
	query := `
		SELECT cases.id::text AS id,
		       cases.case_number,
		       cases.title,
		       cases.severity,
		       cases.status,
		       cases.assignee_user_id::text AS assignee_user_id,
		       cases.last_event_at,
		       alerts.identity->>'metadata.uid' AS incident_id
		FROM cases
		JOIN case_alerts ON case_alerts.case_id = cases.id
		JOIN alerts ON alerts.id = case_alerts.alert_id`
	arguments := []any{}
	if markers != nil {
		query += " WHERE alerts.identity->>'metadata.uid' = ANY(?::text[])"
		arguments = append(arguments, textArrayLiteral(markers))
	}
	query += " ORDER BY cases.case_number"

	var rows []seededCaseRow
	if err := databaseConnection.WithContext(ctx).Raw(query, arguments...).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read seeded cases: %w", err)
	}
	return rows, nil
}

// textArrayLiteral encodes values as one PostgreSQL text[] literal, so the
// query binds a single value instead of GORM expanding the slice into
// comma-separated placeholders.
func textArrayLiteral(values []string) string {
	quoted := make([]string, len(values))
	escaper := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	for index, value := range values {
		quoted[index] = `"` + escaper.Replace(value) + `"`
	}
	return "{" + strings.Join(quoted, ",") + "}"
}

// buildCorpus places one incident per case in a safe hour window and spreads
// the events over the last 30 days. Expired incidents get an older window in
// their own dataset.
func buildCorpus(seed int64, now time.Time) ([]incident, error) {
	plans := corpusPlans(seed)
	windows, err := safeWindows(now)
	if err != nil {
		return nil, err
	}
	return placeCorpusIncidents(plans, windows, now)
}

// placeCorpusIncidents spreads the active plans over the safe windows and
// gives the expired plans their own older window.
func placeCorpusIncidents(plans []incident, windows []time.Time, now time.Time) ([]incident, error) {
	if len(windows) == 0 {
		return nil, fmt.Errorf(
			"no safe windows: every one-hour window in the last %d days touches a console range edge",
			int(corpusSpan.Hours()/24))
	}

	active := make([]incident, 0, len(plans))
	var expired []incident
	for _, plan := range plans {
		if plan.Expired {
			expired = append(expired, plan)
			continue
		}
		active = append(active, plan)
	}

	step := len(windows) / len(active)
	if step < 1 {
		step = 1
	}
	assignments := make(map[int][]int, len(active))
	for index := range active {
		windowIndex := index * step
		if windowIndex >= len(windows) {
			windowIndex = len(windows) - 1
		}
		assignments[windowIndex] = append(assignments[windowIndex], index)
	}

	incidents := make([]incident, 0, len(plans))
	for windowIndex, planIndexes := range assignments {
		band := 50 * time.Minute / time.Duration(len(planIndexes))
		for slot, planIndex := range planIndexes {
			plan := active[planIndex]
			bandStart := windows[windowIndex].Add(5*time.Minute + time.Duration(slot)*band)
			plan.WindowStart = windows[windowIndex]
			plan.Events = spreadEventTimes(bandStart, band*4/5, plan.EventCount)
			incidents = append(incidents, plan)
		}
	}

	for _, plan := range expired {
		plan.WindowStart = now.Add(-expiredEventAge).Truncate(time.Hour)
		plan.Events = spreadEventTimes(plan.WindowStart.Add(10*time.Minute), 40*time.Minute, plan.EventCount)
		incidents = append(incidents, plan)
	}

	slices.SortFunc(incidents, func(left, right incident) int {
		if comparison := left.WindowStart.Compare(right.WindowStart); comparison != 0 {
			return comparison
		}
		return cmp.Compare(left.ID, right.ID)
	})
	return incidents, nil
}

// corpusPlans lays out the purpose table with a cycling severity and
// detection, so every purpose sees a spread and the queue sees all of both.
func corpusPlans(seed int64) []incident {
	random := rand.New(rand.NewPCG(uint64(seed), 0x5eed5eed5eed5eed))
	total := 0
	for _, purpose := range purposeTable {
		total += purpose.Cases
	}

	incidents := make([]incident, 0, total)
	for purposeIndex, purpose := range purposeTable {
		for caseIndex := 1; caseIndex <= purpose.Cases; caseIndex++ {
			owner := corpusDetections[(purposeIndex+caseIndex)%len(corpusDetections)]
			if purpose.Detection != nil {
				owner = *purpose.Detection
			}
			eventCount := purpose.EventCount
			if eventCount == 0 {
				eventCount = 1 + random.IntN(3)
			}
			incidents = append(incidents, incident{
				ID:          fmt.Sprintf("%s-%d", purpose.Name, caseIndex),
				Purpose:     purpose.Name,
				Part:        purpose.Part,
				Number:      caseIndex,
				Title:       fmt.Sprintf("%s: %s #%d", owner.Name, purpose.Name, caseIndex),
				Severity:    incidentSeverities[(purposeIndex+caseIndex)%len(incidentSeverities)],
				DetectionID: owner.ID,
				EventCount:  eventCount,
				UserID:      purpose.UserID,
				LongValue:   purpose.LongValue,
				Expired:     purpose.Expired,
			})
		}
	}
	return incidents
}

// safeWindows lists one-hour windows, newest first, whose every instant stays
// clear of every range edge, and which end at least 2 minutes before now.
func safeWindows(now time.Time) ([]time.Time, error) {
	newestEnd := now.Add(-eventFutureMargin).Truncate(time.Hour)
	oldestStart := now.Add(-corpusSpan)
	edges, err := rangeEdgeTimes(now)
	if err != nil {
		return nil, err
	}
	forbidden := make([]timeInterval, len(edges))
	for index, edge := range edges {
		forbidden[index] = timeInterval{Start: edge.Add(-eventEdgeMargin), End: edge.Add(eventEdgeMargin)}
	}

	starts := make([]time.Time, 0, 720)
	for start := newestEnd.Add(-time.Hour); !start.Before(oldestStart); start = start.Add(-time.Hour) {
		end := start.Add(time.Hour)
		if intersectsAny(start, end, forbidden) {
			continue
		}
		starts = append(starts, start)
	}
	return starts, nil
}

// rangeEdgeTimes resolves the console's relative presets against now.
func rangeEdgeTimes(now time.Time) ([]time.Time, error) {
	edges := make([]time.Time, 0, len(rangeEdgeExpressions))
	for _, expression := range rangeEdgeExpressions {
		edge, err := paging.ParseTime(expression, now)
		if err != nil {
			return nil, fmt.Errorf("parse range edge %q: %w", expression, err)
		}
		edges = append(edges, edge)
	}
	return edges, nil
}

func intersectsAny(start, end time.Time, intervals []timeInterval) bool {
	for _, interval := range intervals {
		if start.Before(interval.End) && end.After(interval.Start) {
			return true
		}
	}
	return false
}

// spreadEventTimes spreads count event times over span, whole seconds apart.
func spreadEventTimes(start time.Time, span time.Duration, count int) []time.Time {
	times := make([]time.Time, count)
	if count == 1 {
		times[0] = start.Add(span / 2).Truncate(time.Second)
		return times
	}
	step := span / time.Duration(count-1)
	for index := range times {
		times[index] = start.Add(time.Duration(index) * step).Truncate(time.Second)
	}
	return times
}

// buildIncidentRecords turns incidents into the dataset records the seed
// writes, grouped by dataset. Each incident is marked twice: product_log_id
// identifies it and product_event_type names the detection that owns it.
func buildIncidentRecords(incidents []incident, runID string) map[string][]dataset.Record {
	records := make(map[string][]dataset.Record)
	for _, item := range incidents {
		datasetName := e2eDatasetName
		if item.Expired {
			datasetName = e2eExpiringDatasetName
		}
		for eventIndex, eventTime := range item.Events {
			records[datasetName] = append(records[datasetName], dataset.Record{
				Key: dataset.SourceKey{
					FetcherInstanceID: e2eFetcherInstance,
					Index:             e2eSourceIndex,
					DocumentID:        fmt.Sprintf("%s-%d", item.ID, eventIndex+1),
				},
				EventTime: eventTime,
				Event:     incidentEvent(item, eventIndex, eventTime),
				RunID:     runID,
			})
		}
	}
	return records
}

func incidentEvent(item incident, eventIndex int, eventTime time.Time) ocsf.Event {
	userID := item.UserID
	if userID == "" {
		userID = fmt.Sprintf("%s-user", item.ID)
	}
	if item.LongValue && eventIndex == 0 {
		// The evidence table's User column is a nowrap summary column, so the
		// long value widens the table and exercises its scroll frame.
		userID = strings.Repeat("a", longEvidenceRunes)
	}
	event := ocsf.NewBaseEvent(eventTime)
	base, _ := event.AsBaseEvent()
	base.ActivityID = ocsf.ActivityOther
	base.TypeUID = ocsf.TypeBaseEventOther
	base.Metadata.LoggedTime = eventTime.UTC().UnixMilli()
	base.Metadata.Product.VendorName = "simple-siem"
	base.Metadata.Product.Name = "e2e-seed"
	base.Metadata.EventCode = item.DetectionID
	base.Metadata.UID = item.ID
	base.Message = item.Title
	base.Actor = ocsf.Actor{User: ocsf.User{Name: userID}}
	base.Unmapped = map[string]any{"e2e_severity": string(item.Severity)}
	return event
}
func isSeverity(value string) bool {
	switch detection.Severity(value) {
	case detection.SeverityLow, detection.SeverityMedium, detection.SeverityHigh:
		return true
	default:
		return false
	}
}

func formatInstant(value time.Time) string {
	return value.UTC().Format(time.RFC3339)
}

// writeJSONLine prints one JSON document and keeps encoding errors off stdout.
func writeJSONLine(stdout, stderr io.Writer, value any) int {
	encoded, err := json.Marshal(value)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, string(encoded))
	return 0
}

func newFlagSet(name string, stderr io.Writer, usage string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprintln(stderr, usage) }
	return flags
}

func parseFlags(flags *flag.FlagSet, args []string) (status int, done bool) {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		return 2, true
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return 2, true
	}
	return 0, false
}

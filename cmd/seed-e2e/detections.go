package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/detections/bruteforcelogin"
	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/cases"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"gorm.io/gorm"
)

const (
	loginDetectionID = "brute-force-then-success"
	loginDatasetName = "auth_events"
	loginPipelineID  = "auth-events"
	loginEventSource = "e2e-login"
	loginUserName    = "e2e-login-user"
	loginHostName    = "e2e-login-host"
	loginSourceIP    = "203.0.113.7"
	loginFailures    = 10
	loginRetention   = 72 * time.Hour
	loginWindowSize  = 15 * time.Minute
	loginEvery       = 5 * time.Minute

	e2eDatasetName         = "e2e_events"
	e2eExpiringDatasetName = "e2e_expiring"
)

type loginMatchResult struct {
	CaseRef
	RunID     string    `json:"runId"`
	WindowEnd time.Time `json:"windowEnd"`
}

// seedDetection describes one detection that exists only in the seed, so it
// can never reach the production registry. Dataset is its only input.
type seedDetection struct {
	ID       string
	Name     string
	Severity string
	Dataset  string
}

// incidentDetection turns the seed's events into one proposal per incident.
// The incident marker is metadata.uid; the detection only reads events whose
// metadata.event_code names it.
type incidentDetection struct {
	detection seedDetection
}

// incidentGroup is the window's records of one incident, oldest first.
type incidentGroup struct {
	first    dataset.Record
	evidence []detection.Evidence
}

// corpusDetections are the five detections the purpose table cycles through.
var corpusDetections = []seedDetection{
	{"e2e-suspicious-signin", "Suspicious sign-in from a new location", "MEDIUM", e2eDatasetName},
	{"e2e-privilege-change", "Unexpected privilege change", "HIGH", e2eDatasetName},
	{"e2e-data-transfer", "Large transfer to an unusual destination", "HIGH", e2eDatasetName},
	{"e2e-malware-beacon", "Repeated beacon to a command host", "HIGH", e2eDatasetName},
	{"e2e-policy-violation", "Security policy violation", "LOW", e2eDatasetName},
}

// expiryDetection owns the expiredEvidence case, whose cached event the seed
// expires.
var expiryDetection = seedDetection{
	"e2e-expired-evidence", "Incident whose cached event has expired", "MEDIUM", e2eExpiringDatasetName,
}

// seedDetections is every seed detection in registration order. Concat copies,
// so a later append to corpusDetections cannot alias this slice.
var seedDetections = slices.Concat(corpusDetections, []seedDetection{expiryDetection})

// seedLoginMatch writes one window of failed logons followed by a success and
// runs the real compiled login detection over it as a scheduled ENABLED run.
func seedLoginMatch(ctx context.Context, databaseConnection *gorm.DB, publicURL string,
	now time.Time, logger *slog.Logger) (loginMatchResult, error) {
	retention := config.Duration(loginRetention)
	registry, err := detection.ValidateRegistrations([]detection.Registration{bruteforcelogin.Registration},
		config.Files{Pipelines: []config.Pipeline{{
			ID: loginPipelineID,
			Outputs: map[string]config.Output{
				loginDatasetName: {Retention: &retention},
			},
		}}})
	if err != nil {
		return loginMatchResult{}, fmt.Errorf("validate the login detection: %w", err)
	}

	windowEnd := now.UTC().Truncate(loginEvery)
	records, err := loginMatchRecords(windowEnd)
	if err != nil {
		return loginMatchResult{}, err
	}
	store := dataset.NewPostgresStore(databaseConnection)
	if err := writeLoginEvents(ctx, databaseConnection, store, records, windowEnd); err != nil {
		return loginMatchResult{}, err
	}
	runner := &detection.Runner{
		Database: databaseConnection,
		Store:    store,
		Registry: registry,
		Logger:   logger,
		Alerts: &alerts.Service{
			Hooks: cases.NewService(databaseConnection, publicURL, maxSeedCasesPerHour),
		},
	}
	result, err := runner.RunWindow(ctx, registry.Registrations[loginDetectionID], windowEnd,
		detection.RunOptions{Scheduled: true})
	if err != nil {
		return loginMatchResult{}, fmt.Errorf("run the login detection: %w", err)
	}
	if result.Status != detection.RunStatusOK || result.Mode != detection.RunModeEnabled ||
		result.AlertsCreated != 1 {
		return loginMatchResult{}, fmt.Errorf(
			"login match run = %s/%s with %d alerts, want an OK ENABLED run creating one alert",
			result.Status, result.Mode, result.AlertsCreated)
	}

	var reference CaseRef
	err = databaseConnection.WithContext(ctx).Raw(`
		SELECT cases.id::text AS id, cases.case_number AS number
		FROM cases
		JOIN case_alerts ON case_alerts.case_id = cases.id
		JOIN alerts ON alerts.id = case_alerts.alert_id
		WHERE alerts.detection_id = ?
		ORDER BY cases.case_number DESC
		LIMIT 1`, loginDetectionID).Scan(&reference).Error
	if err != nil {
		return loginMatchResult{}, fmt.Errorf("read the login match case: %w", err)
	}
	if reference.ID == "" {
		return loginMatchResult{}, errors.New("the login match created no case")
	}
	return loginMatchResult{CaseRef: reference, RunID: result.RunID, WindowEnd: windowEnd}, nil
}

func loginMatchRecords(windowEnd time.Time) ([]dataset.Record, error) {
	records := make([]dataset.Record, 0, loginFailures+1)
	start := windowEnd.Add(-10 * time.Minute)
	for index := 0; index < loginFailures; index++ {
		eventTime := start.Add(time.Duration(index) * 30 * time.Second)
		record, err := loginRecord(eventTime, fmt.Sprintf("login-failure-%d", index+1), ocsf.StatusFailure)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	successTime := windowEnd.Add(-time.Minute)
	success, err := loginRecord(successTime, "login-success", ocsf.StatusSuccess)
	if err != nil {
		return nil, err
	}
	return append(records, success), nil
}

func loginRecord(eventTime time.Time, documentID string, status ocsf.StatusID) (dataset.Record, error) {
	event := ocsf.NewAuthentication(eventTime, ocsf.ActivityLogon)
	auth, ok := event.AsAuthentication()
	if !ok {
		return dataset.Record{}, errors.New("login event is not an authentication event")
	}
	auth.User.Name = loginUserName
	auth.DstEndpoint.Hostname = loginHostName
	auth.SrcEndpoint.IP = loginSourceIP
	auth.StatusID = status
	auth.StatusDetail = "Failed password"
	if status == ocsf.StatusSuccess {
		auth.StatusDetail = "Accepted password"
	}
	enriched, problems := ocsf.EnrichAndValidate(event)
	if len(problems) != 0 {
		return dataset.Record{}, fmt.Errorf("build login event %s: %v", documentID, problems)
	}
	return dataset.Record{
		Key: dataset.SourceKey{
			FetcherInstanceID: loginEventSource,
			Index:             "auth",
			DocumentID:        documentID,
		},
		EventTime: eventTime,
		Event:     enriched,
		RunID:     "e2e-login-match",
	}, nil
}

func writeLoginEvents(ctx context.Context, databaseConnection *gorm.DB, store dataset.Store,
	records []dataset.Record, watermark time.Time) error {
	err := runStoreTransaction(ctx, databaseConnection, loginDatasetName, "register",
		func(ctx context.Context, transaction *gorm.DB) error {
			return store.RegisterDataset(ctx, transaction, dataset.Dataset{
				Name:            loginDatasetName,
				PipelineID:      loginPipelineID,
				Retention:       loginRetention,
				AllowedLateness: 0,
			})
		})
	if err != nil {
		return err
	}
	return runStoreTransaction(ctx, databaseConnection, loginDatasetName, "write",
		func(ctx context.Context, transaction *gorm.DB) error {
			return store.WriteBatch(ctx, transaction, loginDatasetName, dataset.Batch{
				RunID:          "e2e-login-match",
				Records:        records,
				FetchWatermark: watermark,
			})
		})
}

// setDetectionState moves the login detection between e2e-only fixture states
// without adding a product route.
func setDetectionState(ctx context.Context, databaseConnection *gorm.DB, state string) error {
	database := databaseConnection.WithContext(ctx)
	switch state {
	case "failed":
		var lastDone time.Time
		if err := database.Raw(`
			SELECT window_end FROM detection_runs
			WHERE detection_id = ? AND trigger = 'SCHEDULED' AND status = 'OK'
			ORDER BY window_end DESC LIMIT 1`, loginDetectionID).Scan(&lastDone).Error; err != nil {
			return fmt.Errorf("read the last completed login window: %w", err)
		}
		if lastDone.IsZero() {
			return errors.New("the login detection has no completed scheduled window")
		}
		windowEnd := lastDone.Add(loginEvery)
		var databaseNow time.Time
		if err := database.Raw("SELECT now()").Scan(&databaseNow).Error; err != nil {
			return fmt.Errorf("read the database clock: %w", err)
		}
		err := database.Exec(`
			INSERT INTO detection_runs (detection_id, detection_version, status,
			                            window_start, window_end, revision, rows_read,
			                            proposals, mode, trigger, error, started_at, finished_at)
			VALUES (?, '1.0.0', 'FAILED', ?, ?, 1, 0, 0, 'ENABLED', 'SCHEDULED',
			        'detection evaluation failed', ?, ?)`,
			loginDetectionID, windowEnd.Add(-loginWindowSize), windowEnd,
			databaseNow, databaseNow).Error
		if err != nil {
			return fmt.Errorf("record the failed login run: %w", err)
		}
		return nil
	case "disabled":
		err := database.Exec(`
			INSERT INTO detection_runtime (detection_id, status, reason)
			VALUES (?, 'DISABLED', 'e2e fixture')
			ON CONFLICT (detection_id) DO UPDATE
			SET status = 'DISABLED', reason = 'e2e fixture', changed_at = now(),
			    version = detection_runtime.version + 1`, loginDetectionID).Error
		if err != nil {
			return fmt.Errorf("disable the login detection: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unknown detection state %q", state)
	}
}

// seedDetectionHistory inserts manual login runs in the past, so the browser
// can exercise bounded history pagination and sanitized failure text.
func seedDetectionHistory(ctx context.Context, databaseConnection *gorm.DB, count int) (map[string]any, error) {
	if count < 1 || count > 100 {
		return nil, fmt.Errorf("count must be between 1 and 100")
	}
	base := time.Now().UTC().Truncate(time.Second).Add(-40 * 24 * time.Hour)
	err := databaseConnection.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		for index := 0; index < count; index++ {
			windowEnd := base.Add(time.Duration(index) * 15 * time.Minute)
			status, mode := "OK", "ENABLED"
			if index%5 == 0 {
				mode = "SHADOW"
			}
			var runError any
			if index == count-1 {
				status, mode, runError = "FAILED", "SHADOW", "internal e2e detail"
			}
			err := transaction.Exec(`
				INSERT INTO detection_runs (detection_id, detection_version, status,
				                            window_start, window_end, revision, rows_read,
				                            proposals, mode, trigger, alerts_created,
				                            alerts_merged, proposals_deduplicated, error,
				                            started_at, finished_at)
				VALUES (?, '1.0.0', ?, ?, ?, 1, 12, 0, ?, 'MANUAL', 0, 0, 0, ?, ?, ?)`,
				loginDetectionID, status, windowEnd.Add(-loginWindowSize), windowEnd,
				mode, runError, windowEnd, windowEnd.Add(842*time.Millisecond)).Error
			if err != nil {
				return fmt.Errorf("insert login history run %d: %w", index, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"count": count}, nil
}

// seedDetectionRewind moves the latest completed scheduled login window back so
// the scheduler has windows due from the already seeded input watermark.
func seedDetectionRewind(ctx context.Context, databaseConnection *gorm.DB,
	minutes int) (map[string]any, error) {
	var windowEnd time.Time
	err := databaseConnection.WithContext(ctx).Raw(`
		UPDATE detection_runs
		SET window_start = window_start - make_interval(mins => ?),
		    window_end = window_end - make_interval(mins => ?),
		    started_at = started_at - make_interval(mins => ?),
		    finished_at = finished_at - make_interval(mins => ?)
		WHERE id = (
			SELECT id FROM detection_runs
			WHERE detection_id = ? AND trigger = 'SCHEDULED' AND status = 'OK'
			ORDER BY started_at DESC, id DESC
			LIMIT 1
		)
		RETURNING window_end`, minutes, minutes, minutes, minutes, loginDetectionID).Scan(&windowEnd).Error
	if err != nil {
		return nil, fmt.Errorf("rewind the latest login run: %w", err)
	}
	if windowEnd.IsZero() {
		return nil, errors.New("the login detection has no completed scheduled window")
	}
	return map[string]any{"windowEnd": windowEnd.UTC().Format(time.RFC3339)}, nil
}

// seedCatalog compiles the seed detections once: in registration order for
// validation and keyed by manifest ID for the window runs.
func seedCatalog() ([]detection.Registration, map[string]detection.Registration) {
	ordered := make([]detection.Registration, 0, len(seedDetections))
	byID := make(map[string]detection.Registration, len(seedDetections))
	for _, seed := range seedDetections {
		registration := detection.Registration{
			Manifest: seedManifest(seed),
			Logic:    incidentDetection{detection: seed},
		}
		ordered = append(ordered, registration)
		byID[seed.ID] = registration
	}
	return ordered, byID
}

// seedManifest builds the YAML manifest of one seed detection. Every seed
// incident is a fresh alert, so incidents never coalesce.
func seedManifest(seed seedDetection) []byte {
	return fmt.Appendf(nil, `id: %s
version: 1.0.0
name: %q
description: Seed-only detection for the console end-to-end corpus.
owner: console
severity: %s
tags: [e2e]
initialStatus: ENABLED

inputs:
  - dataset: %s
    typeUids: [99]
    onStalledInput: wait

window:
  size: 1h
  every: 1h

budgets:
  timeout: 30s
  maxRows: 100000
  maxProposals: 1000
  maxEvidencePerProposal: 1000

alerting:
  mode: ALWAYS_NEW
  identitySchemaVersion: 1
  identityFields:
    - path: metadata.uid
      required: true
  maxAlertSpan: 24h
`, seed.ID, seed.Name, seed.Severity, seed.Dataset)
}

func (logic incidentDetection) Evaluate(ctx context.Context, window detection.Window) ([]detection.Proposal, error) {
	groups := make(map[string]*incidentGroup)
	for record, err := range window.Events(ctx, logic.detection.Dataset) {
		if err != nil {
			return nil, err
		}
		base, ok := record.Event.AsBaseEvent()
		if !ok || base.Metadata.EventCode != logic.detection.ID {
			continue
		}
		marker := base.Metadata.UID
		if marker == "" {
			continue
		}
		group, known := groups[marker]
		if !known {
			group = &incidentGroup{first: record}
			groups[marker] = group
		}
		group.evidence = append(group.evidence, detection.EvidenceOf(record))
	}

	proposals := make([]detection.Proposal, 0, len(groups))
	for _, group := range groups {
		severity, err := incidentSeverity(group.first.Event, logic.detection.Severity)
		if err != nil {
			return nil, err
		}
		proposals = append(proposals, detection.Proposal{
			Subject:  group.first.Event,
			Summary:  incidentTitle(group.first.Event),
			Severity: severity,
			Evidence: group.evidence,
		})
	}
	slices.SortFunc(proposals, func(left, right detection.Proposal) int {
		if order := left.Subject.EventTime().Compare(right.Subject.EventTime()); order != 0 {
			return order
		}
		return cmp.Compare(incidentUID(left.Subject), incidentUID(right.Subject))
	})
	return proposals, nil
}

func incidentTitle(event ocsf.Event) string {
	base, ok := event.AsBaseEvent()
	if ok && base.Message != "" {
		return base.Message
	}
	return "Seeded incident"
}

func incidentUID(event ocsf.Event) string {
	base, ok := event.AsBaseEvent()
	if !ok {
		return ""
	}
	return base.Metadata.UID
}

// incidentSeverity reads the severity the seed stored in the event's
// unmapped fields, falling back to the detection manifest's severity when
// the event has none. A value outside the enum is an error, not a silent
// downgrade.
func incidentSeverity(event ocsf.Event, fallback string) (detection.Severity, error) {
	base, ok := event.AsBaseEvent()
	if !ok {
		return detection.Severity(fallback), nil
	}
	value, _ := base.Unmapped["e2e_severity"].(string)
	if value == "" {
		return detection.Severity(fallback), nil
	}
	severity := detection.Severity(value)
	switch severity {
	case detection.SeverityLow, detection.SeverityMedium, detection.SeverityHigh:
		return severity, nil
	default:
		return "", fmt.Errorf("incident %q has invalid severity %q", base.Metadata.UID, value)
	}
}

// seedRegistry validates the seed detections against an in-memory pipeline
// that writes both seed datasets, so every seed detection is active. It also
// returns the registrations it compiled, keyed by manifest ID, so a window run
// does not compile them again.
func seedRegistry() (detection.Registry, map[string]detection.Registration, error) {
	ordered, byID := seedCatalog()

	retention := config.Duration(corpusRetention)
	registry, err := detection.ValidateRegistrations(ordered, config.Files{
		Pipelines: []config.Pipeline{{
			ID: seedPipelineID,
			Outputs: map[string]config.Output{
				e2eDatasetName:         {Retention: &retention},
				e2eExpiringDatasetName: {Retention: &retention},
			},
		}},
	})
	if err != nil {
		return detection.Registry{}, nil, err
	}
	return registry, byID, nil
}

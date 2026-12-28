package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
)

const (
	e2eDatasetName         = "e2e_events"
	e2eExpiringDatasetName = "e2e_expiring"
)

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

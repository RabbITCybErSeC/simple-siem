package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/udm"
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
// The incident marker is metadata.product_log_id; the detection only reads
// events whose metadata.product_event_type names it.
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
    eventTypes: [GENERIC_EVENT]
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
    - path: metadata.product_log_id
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
		if record.Event.Metadata.ProductEventType != logic.detection.ID {
			continue
		}
		marker := record.Event.Metadata.ProductLogID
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
		if order := left.Subject.Metadata.EventTimestamp.Compare(right.Subject.Metadata.EventTimestamp); order != 0 {
			return order
		}
		return cmp.Compare(left.Subject.Metadata.ProductLogID, right.Subject.Metadata.ProductLogID)
	})
	return proposals, nil
}

func incidentTitle(event udm.Event) string {
	if title := event.SecurityResult.Summary; title != "" {
		return title
	}
	return "Seeded incident"
}

// incidentSeverity reads the severity the seed stored in the event's
// additional fields, falling back to the detection manifest's severity when
// the event has none. A value outside the enum is an error, not a silent
// downgrade.
func incidentSeverity(event udm.Event, fallback string) (detection.Severity, error) {
	value := event.Additional["e2e_severity"]
	if value == "" {
		return detection.Severity(fallback), nil
	}
	severity := detection.Severity(value)
	switch severity {
	case detection.SeverityLow, detection.SeverityMedium, detection.SeverityHigh:
		return severity, nil
	default:
		return "", fmt.Errorf("incident %q has invalid severity %q", event.Metadata.ProductLogID, value)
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

package detectiontest_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection/detectiontest"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
)

const manifestYAML = `id: brute-force-then-success
version: 1.0.0
name: Brute force followed by a successful login
owner: secops
severity: HIGH
inputs:
  - dataset: auth_events
    typeUids: [300201]
window:
  size: 15m
  every: 5m
budgets:
  timeout: 30s
  maxRows: 1000000
  maxProposals: 100
  maxEvidencePerProposal: 1000
alerting:
  mode: MERGE
  identitySchemaVersion: 1
  identityFields:
    - path: user.name
      required: true
    - path: dst_endpoint.hostname
  coalesceWindow: 2h
  maxAlertSpan: 24h
`

const fixtureJSON = `{
  "window": {"start": "2026-05-11T10:00:00Z", "end": "2026-05-11T10:15:00Z"},
  "datasets": {
    "auth_events": [
      {
        "sourceKey": {"fetcherInstanceId": "fixture", "index": "auth", "documentId": "1"},
        "event": {
          "time": 1778493660000,
          "class_uid": 3002,
          "category_uid": 3,
          "activity_id": 1,
          "type_uid": 300201,
          "severity_id": 1,
          "status_id": 2,
          "metadata": {
            "version": "1.9.0",
            "product": {"vendor_name": "Test", "name": "sshd"}
          },
          "user": {"name": "alice"},
          "dst_endpoint": {"hostname": "web01"}
        }
      }
    ]
  },
  "expect": {
    "proposals": [
      {"identity": {"user.name": "alice"}, "severity": "HIGH", "evidenceCount": 1}
    ]
  }
}`

type stubDetection func(ctx context.Context, window detection.Window) ([]detection.Proposal, error)

func (stub stubDetection) Evaluate(ctx context.Context, window detection.Window) ([]detection.Proposal, error) {
	return stub(ctx, window)
}

func TestRunFixture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "positive.json")
	if err := os.WriteFile(path, []byte(fixtureJSON), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	registration := detection.Registration{
		Manifest: []byte(manifestYAML),
		Logic: stubDetection(func(ctx context.Context, window detection.Window) ([]detection.Proposal, error) {
			var evidence []detection.Evidence
			for record, err := range window.Events(ctx, "auth_events") {
				if err != nil {
					return nil, err
				}
				evidence = append(evidence, detection.EvidenceOf(record))
			}
			subject := ocsf.NewAuthentication(time.Date(2026, 5, 11, 10, 1, 0, 0, time.UTC), ocsf.ActivityLogon)
			auth, _ := subject.AsAuthentication()
			auth.User.Name = "alice"
			auth.DstEndpoint.Hostname = "web01"
			return []detection.Proposal{{
				Subject:  subject,
				Summary:  "failed logon",
				Evidence: evidence,
			}}, nil
		}),
	}

	detectiontest.RunFixture(t, registration, path)
}

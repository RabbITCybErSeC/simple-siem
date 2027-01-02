package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseDetectionManifest(t *testing.T) {
	data, err := os.ReadFile("testdata/manifests/valid.yaml")
	if err != nil {
		t.Fatalf("read valid manifest: %v", err)
	}
	manifestYAML := string(data)

	want := DetectionManifest{
		ID:            "brute-force-then-success",
		Version:       "1.0.0",
		Name:          "Brute force followed by a successful login",
		Owner:         "secops",
		Severity:      "HIGH",
		Tags:          []string{"attack.t1110"},
		InitialStatus: "SHADOW",
		Inputs: []DetectionInput{{
			Dataset:        "auth_events",
			TypeUIDs:       []int{300201},
			OnStalledInput: "wait",
		}},
		Window: DetectionWindow{
			Size:  Duration(15 * time.Minute),
			Every: Duration(5 * time.Minute),
		},
		Budgets: DetectionBudgets{
			Timeout:                Duration(30 * time.Second),
			MaxRows:                1000000,
			MaxProposals:           100,
			MaxEvidencePerProposal: 1000,
		},
		Alerting: DetectionAlerting{
			Mode:                  "MERGE",
			IdentitySchemaVersion: 1,
			IdentityFields: []IdentityField{
				{Path: "user.name", Required: true},
				{Path: "dst_endpoint.hostname", Fallback: "dst_endpoint.ip"},
			},
			CoalesceWindow: Duration(2 * time.Hour),
			MaxAlertSpan:   Duration(24 * time.Hour),
		},
	}

	tests := []struct {
		name         string
		replacements [][2]string
		want         *DetectionManifest
		wantErrors   []string
	}{
		{
			name: "detection contract example",
			want: &want,
		},
		{
			name: "defaults applied",
			replacements: [][2]string{
				{"initialStatus: SHADOW\n", ""},
				{"    onStalledInput: wait\n", ""},
				{"  mode: MERGE\n", ""},
			},
			want: &want,
		},
		{
			name: "analyst guidance and access tags",
			replacements: [][2]string{{
				"tags: [attack.t1110]\n",
				"tags: [attack.t1110]\n" +
					"riskDescription: A successful login may indicate account takeover.\n" +
					"analystSteps:\n" +
					"  - Verify the account against the evidence.\n" +
					"  - Confirm the login with the owner.\n" +
					"accessTags: [identity, hr]\n",
			}},
			want: func() *DetectionManifest {
				expected := want
				expected.RiskDescription = "A successful login may indicate account takeover."
				expected.AnalystSteps = []string{
					"Verify the account against the evidence.",
					"Confirm the login with the owner.",
				}
				expected.AccessTags = []string{"identity", "hr"}
				return &expected
			}(),
		},
		{
			name:         "unknown key",
			replacements: [][2]string{{"id: brute-force-then-success\n", "id: brute-force-then-success\nunknownKey: true\n"}},
			wantErrors:   []string{"unknown field", "unknownKey"},
		},
		{
			name:         "duplicate key",
			replacements: [][2]string{{"id: brute-force-then-success\n", "id: brute-force-then-success\nid: other\n"}},
			wantErrors:   []string{`"id"`, "already defined"},
		},
		{
			name:         "wrong type",
			replacements: [][2]string{{"size: 15m", "size: [15m]"}},
			wantErrors:   []string{"duration must be a string"},
		},
		{
			name:         "invalid id",
			replacements: [][2]string{{"id: brute-force-then-success", "id: Brute_Force"}},
			wantErrors:   []string{"id", "invalid detection id"},
		},
		{
			name:         "invalid version",
			replacements: [][2]string{{"version: 1.0.0", `version: "1.0"`}},
			wantErrors:   []string{"version", "MAJOR.MINOR.PATCH"},
		},
		{
			name:         "missing name",
			replacements: [][2]string{{"name: Brute force followed by a successful login\n", ""}},
			wantErrors:   []string{"name", "required"},
		},
		{
			name:         "invalid severity",
			replacements: [][2]string{{"severity: HIGH", "severity: CRITICAL"}},
			wantErrors:   []string{"severity", "LOW, MEDIUM or HIGH"},
		},
		{
			name:         "invalid initial status",
			replacements: [][2]string{{"initialStatus: SHADOW", "initialStatus: PAUSED"}},
			wantErrors:   []string{"initialStatus", "ENABLED, SHADOW or DISABLED"},
		},
		{
			name: "no inputs",
			replacements: [][2]string{{
				"inputs:\n  - dataset: auth_events\n    typeUids: [300201]\n    onStalledInput: wait\n",
				"inputs: []\n",
			}},
			wantErrors: []string{"inputs", "at least one input"},
		},
		{
			name: "duplicate input dataset",
			replacements: [][2]string{{
				"    onStalledInput: wait\n",
				"    onStalledInput: wait\n  - dataset: auth_events\n    typeUids: [300201]\n",
			}},
			wantErrors: []string{"inputs[1].dataset", "duplicate"},
		},
		{
			name:         "invalid dataset name",
			replacements: [][2]string{{"dataset: auth_events", "dataset: Auth-Events"}},
			wantErrors:   []string{"inputs[0].dataset", "invalid dataset name"},
		},
		{
			name:         "empty type uids",
			replacements: [][2]string{{"typeUids: [300201]", "typeUids: []"}},
			wantErrors:   []string{"inputs[0].typeUids", "at least one typeUid"},
		},
		{
			name:         "non-positive type uid",
			replacements: [][2]string{{"typeUids: [300201]", "typeUids: [0]"}},
			wantErrors:   []string{"inputs[0].typeUids[0]", "must be positive"},
		},
		{
			name:         "negative type uid",
			replacements: [][2]string{{"typeUids: [300201]", "typeUids: [-1]"}},
			wantErrors:   []string{"inputs[0].typeUids[0]", "must be positive"},
		},
		{
			name:         "run partial stalled input policy",
			replacements: [][2]string{{"onStalledInput: wait", "onStalledInput: run_partial"}},
			wantErrors:   []string{"available in Phase 3"},
		},
		{
			name:         "fail stalled input policy needs Phase 3",
			replacements: [][2]string{{"onStalledInput: wait", "onStalledInput: fail"}},
			wantErrors:   []string{"onStalledInput", "available in Phase 3"},
		},
		{
			name:         "invalid stalled input policy",
			replacements: [][2]string{{"onStalledInput: wait", "onStalledInput: skip"}},
			wantErrors:   []string{"onStalledInput", "must be wait"},
		},
		{
			name:         "sub-second window size",
			replacements: [][2]string{{"size: 15m", "size: 1500ms"}},
			wantErrors:   []string{"window.size", "whole number of seconds"},
		},
		{
			name:         "sub-second window every",
			replacements: [][2]string{{"every: 5m", "every: 500ms"}},
			wantErrors:   []string{"window.every", "whole number of seconds"},
		},
		{
			name:         "zero window size",
			replacements: [][2]string{{"size: 15m", "size: 0s"}},
			wantErrors:   []string{"window.size", "must be positive"},
		},
		{
			name:         "zero window every",
			replacements: [][2]string{{"every: 5m", "every: 0s"}},
			wantErrors:   []string{"window.every", "must be positive"},
		},
		{
			name:         "zero budget timeout",
			replacements: [][2]string{{"timeout: 30s", "timeout: 0s"}},
			wantErrors:   []string{"budgets.timeout", "must be positive"},
		},
		{
			name:         "zero max rows",
			replacements: [][2]string{{"maxRows: 1000000", "maxRows: 0"}},
			wantErrors:   []string{"budgets.maxRows", "must be positive"},
		},
		{
			name:         "zero max proposals",
			replacements: [][2]string{{"maxProposals: 100", "maxProposals: 0"}},
			wantErrors:   []string{"budgets.maxProposals", "must be positive"},
		},
		{
			name:         "zero max evidence per proposal",
			replacements: [][2]string{{"maxEvidencePerProposal: 1000", "maxEvidencePerProposal: 0"}},
			wantErrors:   []string{"budgets.maxEvidencePerProposal", "must be positive"},
		},
		{
			name:         "invalid alerting mode",
			replacements: [][2]string{{"mode: MERGE", "mode: MERGE_ALL"}},
			wantErrors:   []string{"alerting.mode", "MERGE, UNIQUE or ALWAYS_NEW"},
		},
		{
			name:         "zero identity schema version",
			replacements: [][2]string{{"identitySchemaVersion: 1", "identitySchemaVersion: 0"}},
			wantErrors:   []string{"alerting.identitySchemaVersion", "at least 1"},
		},
		{
			name: "no identity fields",
			replacements: [][2]string{{
				"  identityFields:\n    - path: user.name\n      required: true\n    - path: dst_endpoint.hostname\n      fallback: dst_endpoint.ip\n",
				"  identityFields: []\n",
			}},
			wantErrors: []string{"alerting.identityFields", "at least one identity field"},
		},
		{
			name:         "no required identity field",
			replacements: [][2]string{{"      required: true", "      required: false"}},
			wantErrors:   []string{"alerting.identityFields", "required"},
		},
		{
			name:         "empty identity path",
			replacements: [][2]string{{"path: dst_endpoint.hostname", `path: ""`}},
			wantErrors:   []string{"alerting.identityFields[1].path", "must not be empty"},
		},
		{
			name:         "duplicate identity path",
			replacements: [][2]string{{"path: dst_endpoint.hostname", "path: user.name"}},
			wantErrors:   []string{"alerting.identityFields[1].path", "duplicate identity path"},
		},
		{
			name:         "zero coalesce window for merge",
			replacements: [][2]string{{"coalesceWindow: 2h", "coalesceWindow: 0s"}},
			wantErrors:   []string{"alerting.coalesceWindow", "MERGE"},
		},
		{
			name:         "zero max alert span",
			replacements: [][2]string{{"maxAlertSpan: 24h", "maxAlertSpan: 0s"}},
			wantErrors:   []string{"alerting.maxAlertSpan", "must be positive"},
		},
		{
			name:         "max alert span below the coalesce window",
			replacements: [][2]string{{"maxAlertSpan: 24h", "maxAlertSpan: 1h"}},
			wantErrors:   []string{"alerting.maxAlertSpan", "at least coalesceWindow"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := manifestYAML
			for _, replacement := range test.replacements {
				if !strings.Contains(input, replacement[0]) {
					t.Fatalf("manifest fixture does not contain %q", replacement[0])
				}
				input = strings.ReplaceAll(input, replacement[0], replacement[1])
			}

			manifest, err := ParseDetectionManifest([]byte(input))

			for _, wantError := range test.wantErrors {
				if err == nil || !strings.Contains(err.Error(), wantError) {
					t.Fatalf("ParseDetectionManifest() error = %v, want an error containing %q", err, wantError)
				}
			}
			if len(test.wantErrors) > 0 {
				if !reflect.DeepEqual(manifest, DetectionManifest{}) {
					t.Fatalf("ParseDetectionManifest() = %+v, want the zero manifest when validation fails", manifest)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseDetectionManifest() error = %v, want nil", err)
			}
			if !strings.Contains(manifest.Description, "Many failed logons for one account on one host, then a success from the same origin inside the window.") {
				t.Errorf("Description = %q, want the manifest description", manifest.Description)
			}

			got, expected := manifest, *test.want
			got.Description, expected.Description = "", ""
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("ParseDetectionManifest() = %+v, want %+v", got, expected)
			}
		})
	}
}

func TestParseDetectionManifestValidatesAccessTags(t *testing.T) {
	data, err := os.ReadFile("testdata/manifests/valid.yaml")
	if err != nil {
		t.Fatalf("read valid manifest: %v", err)
	}
	manifestYAML := string(data)
	withAccessTags := func(line string) string {
		return strings.Replace(manifestYAML, "tags: [attack.t1110]\n", "tags: [attack.t1110]\n"+line, 1)
	}

	if manifest, err := ParseDetectionManifest(data); err != nil {
		t.Fatalf("legacy manifest without accessTags: %v", err)
	} else if manifest.AccessTags != nil {
		t.Errorf("legacy manifest accessTags = %v, want nil", manifest.AccessTags)
	}
	for _, test := range []struct {
		name string
		line string
		want []string
	}{
		{name: "multiple tags", line: "accessTags: [identity, hr]\n", want: []string{"identity", "hr"}},
		{name: "general", line: "accessTags: [general]\n", want: []string{"general"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			manifest, err := ParseDetectionManifest([]byte(withAccessTags(test.line)))
			if err != nil {
				t.Fatalf("ParseDetectionManifest() error = %v, want nil", err)
			}
			if !reflect.DeepEqual(manifest.AccessTags, test.want) {
				t.Errorf("accessTags = %v, want %v", manifest.AccessTags, test.want)
			}
		})
	}

	for _, test := range []struct {
		name string
		line string
		want []string
	}{
		{name: "uppercase tag", line: "accessTags: [Identity]\n", want: []string{"accessTags[0]", "invalid access tag"}},
		{name: "empty tag", line: "accessTags: [\"\"]\n", want: []string{"accessTags[0]", "invalid access tag"}},
		{name: "whitespace tag", line: "accessTags: [\"identity \", hr]\n", want: []string{"accessTags[0]", "invalid access tag"}},
		{name: "non-string-like tag", line: "accessTags: [identity.hr]\n", want: []string{"accessTags[0]", "invalid access tag"}},
		{name: "duplicate tag", line: "accessTags: [identity, identity]\n", want: []string{"accessTags[1]", "duplicate"}},
		{name: "empty list", line: "accessTags: []\n", want: []string{"accessTags", "at least one"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseDetectionManifest([]byte(withAccessTags(test.line)))
			if err == nil {
				t.Fatal("ParseDetectionManifest() returned no error")
			}
			for _, want := range test.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestValidateDetections(t *testing.T) {
	durationPointer := func(value time.Duration) *Duration {
		duration := Duration(value)
		return &duration
	}
	files := Files{Pipelines: []Pipeline{{
		ID: "auth-events",
		Outputs: map[string]Output{
			"auth_events": {From: "ocsf.auth_events", Retention: durationPointer(72 * time.Hour)},
		},
	}}}

	manifest := func(id string, dataset string, size time.Duration) DetectionManifest {
		return DetectionManifest{
			ID:     id,
			Inputs: []DetectionInput{{Dataset: dataset}},
			Window: DetectionWindow{Size: Duration(size)},
		}
	}

	tests := []struct {
		name       string
		files      Files
		manifests  []DetectionManifest
		wantErrors []string
	}{
		{
			name:      "valid manifests",
			files:     files,
			manifests: []DetectionManifest{manifest("brute-force-then-success", "auth_events", 15*time.Minute)},
		},
		{
			name:  "duplicate manifest ids",
			files: files,
			manifests: []DetectionManifest{
				manifest("brute-force-then-success", "auth_events", 15*time.Minute),
				manifest("brute-force-then-success", "auth_events", 15*time.Minute),
			},
			wantErrors: []string{"brute-force-then-success", "duplicate detection id"},
		},
		{
			name:       "unknown input dataset",
			files:      files,
			manifests:  []DetectionManifest{manifest("brute-force-then-success", "edr_events", 15*time.Minute)},
			wantErrors: []string{"brute-force-then-success", "edr_events", "not written by a pipeline"},
		},
		{
			name: "window larger than retention",
			files: Files{Pipelines: []Pipeline{{
				ID: "auth-events",
				Outputs: map[string]Output{
					"auth_events": {From: "ocsf.auth_events", Retention: durationPointer(time.Hour)},
				},
			}}},
			manifests:  []DetectionManifest{manifest("brute-force-then-success", "auth_events", 2*time.Hour)},
			wantErrors: []string{"brute-force-then-success", "window.size", "auth_events", "retention", "2h0m0s", "1h0m0s"},
		},
		{
			name:  "every problem is joined",
			files: files,
			manifests: []DetectionManifest{
				manifest("brute-force-then-success", "auth_events", 15*time.Minute),
				manifest("brute-force-then-success", "unknown_events", 15*time.Minute),
			},
			wantErrors: []string{"duplicate detection id", "unknown_events", "not written by a pipeline"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateDetections(test.files, test.manifests)

			for _, wantError := range test.wantErrors {
				if err == nil || !strings.Contains(err.Error(), wantError) {
					t.Fatalf("ValidateDetections() error = %v, want an error containing %q", err, wantError)
				}
			}
			if len(test.wantErrors) == 0 && err != nil {
				t.Fatalf("ValidateDetections() error = %v, want nil", err)
			}
		})
	}
}

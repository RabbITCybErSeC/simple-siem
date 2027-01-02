package detection

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestRunWindowSnapshotsEvaluatedManifestAccessTags(t *testing.T) {
	logic := stubDetection(func(_ context.Context, window Window) ([]Proposal, error) {
		return []Proposal{proposalAt("alice", "web01", "alice-1", window.Start.Add(time.Minute))}, nil
	})
	fixture := newRunnerFixture(t, logic, configFilesWriting("auth_events"), enableDetection, [2]string{
		"owner: secops\n",
		"owner: secops\naccessTags: [identity, hr]\n",
	})
	fixture.markReady(t, "auth_events")

	// The evaluated registration manifest is authoritative, not a later
	// registry copy or the current YAML on disk.
	registryManifest := fixture.runner.Registry.Manifests[fixture.manifest.ID]
	registryManifest.AccessTags = []string{"legal"}
	fixture.runner.Registry.Manifests[fixture.manifest.ID] = registryManifest

	result, err := fixture.run(t)
	if err != nil {
		t.Fatalf("RunWindow() error = %v, want nil", err)
	}
	if result.AlertsCreated != 1 {
		t.Fatalf("alerts created = %d, want 1", result.AlertsCreated)
	}
	classification, tags := loadAlertAccess(t, fixture)
	if classification != "CLASSIFIED" {
		t.Errorf("classification = %q, want CLASSIFIED", classification)
	}
	if want := []string{"hr", "identity"}; !slices.Equal(tags, want) {
		t.Errorf("access tags = %v, want %v", tags, want)
	}
}

func TestRunWindowLegacyManifestLeavesAlertUnclassified(t *testing.T) {
	logic := stubDetection(func(_ context.Context, window Window) ([]Proposal, error) {
		return []Proposal{proposalAt("alice", "web01", "alice-1", window.Start.Add(time.Minute))}, nil
	})
	fixture := newRunnerFixture(t, logic, configFilesWriting("auth_events"), enableDetection)
	fixture.markReady(t, "auth_events")

	result, err := fixture.run(t)
	if err != nil {
		t.Fatalf("RunWindow() error = %v, want nil", err)
	}
	if result.AlertsCreated != 1 {
		t.Fatalf("alerts created = %d, want 1", result.AlertsCreated)
	}
	classification, tags := loadAlertAccess(t, fixture)
	if classification != "UNCLASSIFIED" || len(tags) != 0 {
		t.Errorf("legacy alert snapshot = %q %v, want UNCLASSIFIED with no tags", classification, tags)
	}
}

func loadAlertAccess(t *testing.T, fixture *runnerFixture) (string, []string) {
	t.Helper()
	var row struct {
		Classification string `gorm:"column:access_classification"`
		Tags           string `gorm:"column:access_tags"`
	}
	err := fixture.database.Raw(`
		SELECT access_classification, access_tags::text AS access_tags
		FROM alerts
		ORDER BY created_at DESC
		LIMIT 1`).Scan(&row).Error
	if err != nil {
		t.Fatalf("load alert access snapshot: %v", err)
	}
	var tags []string
	if err := json.Unmarshal([]byte(row.Tags), &tags); err != nil {
		t.Fatalf("decode alert tags %q: %v", row.Tags, err)
	}
	return row.Classification, tags
}

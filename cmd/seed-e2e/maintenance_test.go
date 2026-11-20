package main

import (
	"context"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/detections"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/pipeline"
	"github.com/RabbITCybErSeC/simple-siem/internal/scheduler"
	"gorm.io/gorm"
)

// seededTables are the tables the e2e corpus writes. A table the corpus leaves
// empty stays in the map with a zero count.
var seededTables = []string{
	"cases",
	"case_alerts",
	"alerts",
	"alert_evidence",
	"alert_occurrences",
	"detection_runs",
	"detection_proposals",
	"pipeline_runs",
	"dataset_events",
	"dataset_quarantine",
}

func countSeededRows(t *testing.T, database *gorm.DB) map[string]int64 {
	t.Helper()
	counts := make(map[string]int64, len(seededTables))
	for _, table := range seededTables {
		var count int64
		if err := database.Raw("SELECT count(*) FROM " + table).Scan(&count).Error; err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		counts[table] = count
	}
	return counts
}

// TestSeededCorpusSurvivesMaintenance is ruling 6's guard: a loop without a
// config directory runs maintenance only, and the fresh corpus it finds must
// survive that maintenance untouched.
func TestSeededCorpusSurvivesMaintenance(t *testing.T) {
	fixture := newSeedFixture(t)
	seedAllParts(t, fixture, 1, time.Now().UTC())
	before := countSeededRows(t, fixture.database)

	registry, err := detection.ValidateRegistrations(detections.All, config.Files{})
	if err != nil {
		t.Fatalf("build the no-config registry: %v", err)
	}
	store := dataset.NewPostgresStore(fixture.database)
	loop := scheduler.New(scheduler.Dependencies{
		Database: fixture.database,
		Files:    config.Files{},
		Registry: registry,
		Store:    store,
		Pipelines: &pipeline.Runner{
			Files:    config.Files{},
			Database: fixture.database,
			Store:    store,
			Logger:   testLogger(),
		},
		Detections: &detection.Runner{
			Database: fixture.database,
			Store:    store,
			Registry: registry,
			Logger:   testLogger(),
		},
		Logger: testLogger(),
	})
	if err := loop.Tick(t.Context()); err != nil {
		t.Fatalf("tick: %v", err)
	}
	// A shutdown cancels the loop's stop context, which ends maintenance
	// between batches. Wait for this tick's maintenance to finish first, as a
	// serve process with real work would.
	deadline := time.Now().Add(30 * time.Second)
	for {
		var completed int64
		err := fixture.database.Raw("SELECT count(*) FROM audit_events WHERE event_name = ?",
			"simple_siem.maintenance.completed").Scan(&completed).Error
		if err != nil {
			t.Fatalf("count completed events: %v", err)
		}
		if completed == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("maintenance did not complete after one tick")
		}
		time.Sleep(25 * time.Millisecond)
	}
	shutdownContext, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := loop.Shutdown(shutdownContext); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	after := countSeededRows(t, fixture.database)
	for _, table := range seededTables {
		if after[table] != before[table] {
			t.Errorf("%s holds %d rows after maintenance, want %d", table, after[table], before[table])
		}
	}
	var completed int64
	err = fixture.database.Raw("SELECT count(*) FROM audit_events WHERE event_name = ?",
		"simple_siem.maintenance.completed").Scan(&completed).Error
	if err != nil {
		t.Fatalf("count completed events: %v", err)
	}
	if completed != 1 {
		t.Errorf("completed events = %d, want 1", completed)
	}
}

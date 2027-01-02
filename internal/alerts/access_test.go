package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

type storedAccessSnapshot struct {
	Classification string
	Tags           []string
}

func TestApplyRejectsMalformedAccessTags(t *testing.T) {
	db := databasetest.New(t)
	runID := insertRun(t, db, testDetectionID)
	service := &Service{}

	for name, tags := range map[string][]string{
		"uppercase":     {"Identity"},
		"empty element": {""},
		"duplicate":     {"identity", "identity"},
		"punctuation":   {"identity.hr"},
	} {
		t.Run(name, func(t *testing.T) {
			proposal := newProposal(runID, testEventTime)
			proposal.AccessTags = tags
			err := db.Transaction(func(tx *gorm.DB) error {
				_, err := service.Apply(context.Background(), tx, mergePolicy(), proposal)
				return err
			})
			if !errors.Is(err, ErrInvalidProposal) {
				t.Fatalf("Apply error = %v, want ErrInvalidProposal", err)
			}
			if got := countRows(t, db, &alertRow{}); got != 0 {
				t.Errorf("alerts = %d, want 0", got)
			}
		})
	}
}

func TestApplySnapshotsCanonicalAccessTags(t *testing.T) {
	db := databasetest.New(t)
	runID := insertRun(t, db, testDetectionID)
	proposal := newProposal(runID, testEventTime)
	proposal.AccessTags = []string{"identity", "hr"}

	outcome := applyProposal(t, db, &Service{}, mergePolicy(), proposal)
	if outcome.Action != ActionCreated {
		t.Fatalf("action = %q, want CREATED", outcome.Action)
	}
	snapshot := loadStoredAccessSnapshot(t, db, outcome.AlertID)
	if snapshot.Classification != "CLASSIFIED" {
		t.Errorf("classification = %q, want CLASSIFIED", snapshot.Classification)
	}
	if want := []string{"hr", "identity"}; !slices.Equal(snapshot.Tags, want) {
		t.Errorf("tags = %v, want sorted %v", snapshot.Tags, want)
	}
}

func TestApplyLegacyProposalIsUnclassified(t *testing.T) {
	db := databasetest.New(t)
	runID := insertRun(t, db, testDetectionID)

	outcome := applyProposal(t, db, &Service{}, mergePolicy(), newProposal(runID, testEventTime))
	if outcome.Action != ActionCreated {
		t.Fatalf("action = %q, want CREATED", outcome.Action)
	}
	snapshot := loadStoredAccessSnapshot(t, db, outcome.AlertID)
	if snapshot.Classification != "UNCLASSIFIED" || len(snapshot.Tags) != 0 {
		t.Errorf("legacy snapshot = %+v, want UNCLASSIFIED with no tags", snapshot)
	}
}

func TestRetriggerTightensAccessTagsAndNeverWeakens(t *testing.T) {
	db := databasetest.New(t)
	runID := insertRun(t, db, testDetectionID)
	service := &Service{}
	policy := mergePolicy()

	first := newProposal(runID, testEventTime)
	first.AccessTags = []string{"identity"}
	created := applyProposal(t, db, service, policy, first)
	if created.Action != ActionCreated {
		t.Fatalf("first action = %q, want CREATED", created.Action)
	}

	second := newProposal(runID, testEventTime.Add(5*time.Minute))
	second.AccessTags = []string{"hr"}
	merged := applyProposal(t, db, service, policy, second)
	if merged.Action != ActionMerged || merged.AlertID != created.AlertID {
		t.Fatalf("second outcome = %+v, want MERGED into %s", merged, created.AlertID)
	}
	snapshot := loadStoredAccessSnapshot(t, db, created.AlertID)
	if snapshot.Classification != "CLASSIFIED" || !slices.Equal(snapshot.Tags, []string{"hr", "identity"}) {
		t.Fatalf("after adding hr = %+v, want CLASSIFIED [hr identity]", snapshot)
	}

	subset := newProposal(runID, testEventTime.Add(10*time.Minute))
	subset.AccessTags = []string{"identity"}
	if outcome := applyProposal(t, db, service, policy, subset); outcome.Action != ActionMerged {
		t.Fatalf("subset action = %q, want MERGED", outcome.Action)
	}
	if snapshot := loadStoredAccessSnapshot(t, db, created.AlertID); !slices.Equal(snapshot.Tags, []string{"hr", "identity"}) {
		t.Errorf("subset retrigger changed tags to %v, want [hr identity]", snapshot.Tags)
	}

	legacy := newProposal(runID, testEventTime.Add(15*time.Minute))
	if outcome := applyProposal(t, db, service, policy, legacy); outcome.Action != ActionMerged {
		t.Fatalf("legacy action = %q, want MERGED", outcome.Action)
	}
	if snapshot := loadStoredAccessSnapshot(t, db, created.AlertID); snapshot.Classification != "UNCLASSIFIED" ||
		!slices.Equal(snapshot.Tags, []string{"hr", "identity"}) {
		t.Errorf("legacy retrigger snapshot = %+v, want UNCLASSIFIED [hr identity]", snapshot)
	}

	legal := newProposal(runID, testEventTime.Add(20*time.Minute))
	legal.AccessTags = []string{"legal"}
	if outcome := applyProposal(t, db, service, policy, legal); outcome.Action != ActionMerged {
		t.Fatalf("legal action = %q, want MERGED", outcome.Action)
	}
	if snapshot := loadStoredAccessSnapshot(t, db, created.AlertID); snapshot.Classification != "UNCLASSIFIED" ||
		!slices.Equal(snapshot.Tags, []string{"hr", "identity", "legal"}) {
		t.Errorf("classified retrigger after legacy = %+v, want UNCLASSIFIED with union tags", snapshot)
	}
}

func TestRecurrenceInheritsAndTightensPreviousAlertSnapshot(t *testing.T) {
	db := databasetest.New(t)
	runID := insertRun(t, db, testDetectionID)
	service := &Service{}
	policy := mergePolicy()

	first := newProposal(runID, testEventTime)
	first.AccessTags = []string{"identity"}
	created := applyProposal(t, db, service, policy, first)
	if created.Action != ActionCreated {
		t.Fatalf("first action = %q, want CREATED", created.Action)
	}
	closeAlert(t, db, created.AlertID)

	recurrence := newProposal(runID, testEventTime.Add(4*time.Hour))
	recurrence.AccessTags = []string{"hr"}
	repeated := applyProposal(t, db, service, policy, recurrence)
	if repeated.Action != ActionCreated || repeated.AlertID == created.AlertID {
		t.Fatalf("recurrence outcome = %+v, want a new CREATED alert", repeated)
	}
	snapshot := loadStoredAccessSnapshot(t, db, repeated.AlertID)
	if snapshot.Classification != "CLASSIFIED" || !slices.Equal(snapshot.Tags, []string{"hr", "identity"}) {
		t.Errorf("recurrence snapshot = %+v, want inherited CLASSIFIED [hr identity]", snapshot)
	}
	var previousAlertID *string
	if err := db.Raw("SELECT previous_alert_id::text AS previous_alert_id FROM alerts WHERE id = ?", repeated.AlertID).
		Scan(&previousAlertID).Error; err != nil {
		t.Fatalf("read previous alert id: %v", err)
	}
	if previousAlertID == nil || *previousAlertID != created.AlertID {
		t.Errorf("previous alert id = %v, want %s", previousAlertID, created.AlertID)
	}

	closeAlert(t, db, repeated.AlertID)
	legacy := newProposal(runID, testEventTime.Add(8*time.Hour))
	restricted := applyProposal(t, db, service, policy, legacy)
	if restricted.Action != ActionCreated {
		t.Fatalf("second recurrence action = %q, want CREATED", restricted.Action)
	}
	snapshot = loadStoredAccessSnapshot(t, db, restricted.AlertID)
	if snapshot.Classification != "UNCLASSIFIED" || !slices.Equal(snapshot.Tags, []string{"hr", "identity"}) {
		t.Errorf("legacy recurrence snapshot = %+v, want UNCLASSIFIED with inherited tags", snapshot)
	}
}

func TestLegacyAlertRetriggerStaysUnclassified(t *testing.T) {
	db := databasetest.New(t)
	runID := insertRun(t, db, testDetectionID)
	service := &Service{}
	policy := mergePolicy()

	created := applyProposal(t, db, service, policy, newProposal(runID, testEventTime))
	if created.Action != ActionCreated {
		t.Fatalf("first action = %q, want CREATED", created.Action)
	}
	retrigger := newProposal(runID, testEventTime.Add(5*time.Minute))
	retrigger.AccessTags = []string{"identity"}
	if outcome := applyProposal(t, db, service, policy, retrigger); outcome.Action != ActionMerged {
		t.Fatalf("retrigger action = %q, want MERGED", outcome.Action)
	}
	snapshot := loadStoredAccessSnapshot(t, db, created.AlertID)
	if snapshot.Classification != "UNCLASSIFIED" || !slices.Equal(snapshot.Tags, []string{"identity"}) {
		t.Errorf("retriggered legacy alert = %+v, want UNCLASSIFIED with identity tag retained", snapshot)
	}
}

func loadStoredAccessSnapshot(t *testing.T, db *gorm.DB, alertID string) storedAccessSnapshot {
	t.Helper()
	var row struct {
		Classification string `gorm:"column:access_classification"`
		Tags           string `gorm:"column:access_tags"`
	}
	err := db.Raw(
		"SELECT access_classification, access_tags::text AS access_tags FROM alerts WHERE id = ?",
		alertID,
	).Scan(&row).Error
	if err != nil {
		t.Fatalf("load alert %s access snapshot: %v", alertID, err)
	}
	var tags []string
	if err := json.Unmarshal([]byte(row.Tags), &tags); err != nil {
		t.Fatalf("decode alert tags %q: %v", row.Tags, err)
	}
	return storedAccessSnapshot{Classification: row.Classification, Tags: tags}
}

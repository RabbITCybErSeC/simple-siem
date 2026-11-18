package main

import (
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
)

// Manifest is the JSON document one `corpus --part` prints: what that part
// created and the state the setup moves each purpose into.
type Manifest struct {
	Part      string                     `json:"part"`
	Seed      int64                      `json:"seed"`
	StartedAt time.Time                  `json:"startedAt"`
	Purposes  map[string]PurposeManifest `json:"purposes"`
}

// PurposeManifest is one named group of seeded cases and the status the setup
// moves the purpose to.
type PurposeManifest struct {
	TargetStatus string      `json:"targetStatus"`
	Cases        []CaseEntry `json:"cases"`
}

// CaseEntry is one seeded case as the tests see it. Status is the real one at
// seed time; TargetStatus is where the setup moves it. LastEventAt anchors the
// queue's own time range around the case.
type CaseEntry struct {
	Number      int64     `json:"number"`
	ID          string    `json:"id"`
	AssigneeID  *string   `json:"assigneeId"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Status      string    `json:"status"`
	LastEventAt time.Time `json:"lastEventAt"`
}

// CaseRef is the JSON document `add` prints for the case it created.
type CaseRef struct {
	Number int64  `json:"number"`
	ID     string `json:"id"`
}

// purposeSpec is one row of design D3's purpose table. EventCount 0 means a
// random 1 to 3; Detection nil means cycle the five corpus detections.
type purposeSpec struct {
	Name       string
	Cases      int
	Part       string
	Status     string
	EventCount int
	Detection  *seedDetection
	UserID     string
	LongValue  bool
	Expired    bool
}

// The corpus runs in three parts so the caller can set who is on call before
// each: the rotation then gives each case its first assignee through the real
// path.
const (
	partUnassigned = "unassigned"
	partRotated    = "rotated"
	partAlice      = "alice"
)

var partOrder = []string{partUnassigned, partRotated, partAlice}

// purposeTable reserves cases for the tests that need a purpose of their own.
// The order is stable so a given seed always deals the same cases.
var purposeTable = []purposeSpec{
	{Name: "queue", Cases: 120, Part: partRotated, Status: "OPEN"},
	{Name: "unassigned", Cases: 12, Part: partUnassigned, Status: "OPEN"},
	{Name: "inProgress", Cases: 8, Part: partAlice, Status: "IN_PROGRESS"},
	{Name: "markup", Cases: 1, Part: partRotated, Status: "OPEN", UserID: markupUserID},
	{Name: "manyEvidence", Cases: 1, Part: partAlice, Status: "OPEN", EventCount: 40, LongValue: true},
	{Name: "expiredEvidence", Cases: 1, Part: partAlice, Status: "OPEN", EventCount: 2, Detection: &expiryDetection, Expired: true},
	{Name: "assign", Cases: 3, Part: partUnassigned, Status: "OPEN"},
	{Name: "startWork", Cases: 2, Part: partAlice, Status: "OPEN"},
	{Name: "conflict", Cases: 2, Part: partAlice, Status: "OPEN"},
	{Name: "dialogs", Cases: 2, Part: partAlice, Status: "OPEN"},
	{Name: "closeKeyboard", Cases: 2, Part: partAlice, Status: "OPEN"},
	{Name: "closeConflict", Cases: 2, Part: partAlice, Status: "OPEN"},
	{Name: "closeStateConflict", Cases: 2, Part: partAlice, Status: "OPEN"},
	{Name: "closeFault", Cases: 2, Part: partAlice, Status: "OPEN"},
	{Name: "bulkClose", Cases: 4, Part: partAlice, Status: "OPEN"},
	{Name: "closed", Cases: 10, Part: partAlice, Status: "CLOSED"},
}

// incident is one seeded case. Before placement it carries its planned event
// count; buildCorpus fills in the window and event times.
type incident struct {
	ID          string
	Purpose     string
	Part        string
	Number      int
	Title       string
	Severity    detection.Severity
	DetectionID string
	EventCount  int
	WindowStart time.Time
	Events      []time.Time
	UserID      string
	LongValue   bool
	Expired     bool
}

// corpusWindowKey groups the incidents one detection run covers.
type corpusWindowKey struct {
	DetectionID string
	Start       time.Time
}

// timeInterval is a forbidden range around a relative-range edge.
type timeInterval struct {
	Start time.Time
	End   time.Time
}

// seededCaseRow is one case read back with the incident marker of its alert.
type seededCaseRow struct {
	ID          string    `gorm:"column:id"`
	CaseNumber  int64     `gorm:"column:case_number"`
	Title       string    `gorm:"column:title"`
	Severity    string    `gorm:"column:severity"`
	Status      string    `gorm:"column:status"`
	AssigneeID  *string   `gorm:"column:assignee_user_id"`
	IncidentID  string    `gorm:"column:incident_id"`
	LastEventAt time.Time `gorm:"column:last_event_at"`
}

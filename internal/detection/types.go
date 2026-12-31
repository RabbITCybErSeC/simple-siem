// Package detection evaluates windows of OCSF records into alert proposals.
package detection

import (
	"context"
	"iter"
	"sync/atomic"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
)

// Detection holds the logic of one detection. It must be deterministic for a
// given window: no clock, no network, no global state, no goroutines.
type Detection interface {
	Evaluate(ctx context.Context, window Window) ([]Proposal, error)
}

// Window is one evaluation range, [Start, End) in event time, with read access
// to the datasets the manifest declares. The runner constructs it; detections
// only read Events.
type Window struct {
	Start    time.Time
	End      time.Time
	Revision int

	reader windowReader
	inputs map[string][]ocsf.TypeUID
	budget *rowBudget
}

// Proposal is "this should be an alert". The runner decides whether it becomes
// a new alert, merges into an open one, or is a no-op.
type Proposal struct {
	Subject  ocsf.Event
	Summary  string
	Details  map[string]string
	Severity Severity
	Evidence []Evidence
}

// Evidence is one dataset record that triggered a proposal.
type Evidence struct {
	SourceKey dataset.SourceKey
	EventTime time.Time
}

// Severity is the alert severity. Its zero value means the manifest default.
type Severity string

const (
	SeverityLow    Severity = "LOW"
	SeverityMedium Severity = "MEDIUM"
	SeverityHigh   Severity = "HIGH"
)

// Registration is one compiled detection: its embedded manifest and its
// logic. The manifest version and the logic cannot drift apart because they
// ship together.
type Registration struct {
	Manifest []byte
	Logic    Detection
}

// RunStatus is the recorded outcome of one detection run.
type RunStatus string

const (
	RunStatusOK       RunStatus = "OK"
	RunStatusFailed   RunStatus = "FAILED"
	RunStatusTimedOut RunStatus = "TIMED_OUT"
)

// PanicMessage is the only panic detail a client sees; the full stack stays in
// the logs and in detection_runs.error for operators.
const PanicMessage = "panic in detection logic"

// RunOptions changes how one run treats its proposals and its window lock.
type RunOptions struct {
	Shadow    bool // store proposals even when the detection is ENABLED
	Scheduled bool // the scheduler chose the window; the zero value records MANUAL
	NoWait    bool // fail with ErrRunInProgress instead of waiting for the window lock
}

// Trigger is why a run happened.
type Trigger string

const (
	TriggerScheduled Trigger = "SCHEDULED"
	TriggerManual    Trigger = "MANUAL"
)

// RunMode is whether a run created alerts or stored proposals.
type RunMode string

const (
	RunModeEnabled RunMode = "ENABLED"
	RunModeShadow  RunMode = "SHADOW"
)

// SkipReasonFailedAttempts and SkipReasonRetention are the exact error texts of
// a skip record: a FAILED SCHEDULED run the scheduler gave up on. Scheduled
// progress tells them apart by these texts because no column records a skip.
const (
	SkipReasonFailedAttempts = "skipped after 3 failed attempts"
	SkipReasonRetention      = "skipped: window older than input retention"
	SkipReasonDisabled       = "skipped: detection was disabled (resumed from now)"
)

// RuntimeState is one detection's control row, with the manifest's
// initialStatus when the database has no row yet.
type RuntimeState struct {
	DetectionID string     `gorm:"column:detection_id"`
	Status      string     `gorm:"column:status"`
	Reason      *string    `gorm:"column:reason"`
	ChangedBy   *string    `gorm:"column:changed_by"`
	ChangedAt   *time.Time `gorm:"column:changed_at"`
	SkipBefore  *time.Time `gorm:"column:skip_before"`
	Version     int        `gorm:"column:version"`
}

// ModeChange is one validated request to move a detection between ENABLED,
// SHADOW and DISABLED.
type ModeChange struct {
	Target     string
	Reason     string
	ResumeFrom string
	Version    int
	ActorID    string
}

// RunRecord is one completed detection_runs row for the bounded history API.
type RunRecord struct {
	ID                    string    `gorm:"column:id"`
	Status                RunStatus `gorm:"column:status"`
	Mode                  RunMode   `gorm:"column:mode"`
	Trigger               Trigger   `gorm:"column:trigger"`
	WindowStart           time.Time `gorm:"column:window_start"`
	WindowEnd             time.Time `gorm:"column:window_end"`
	Revision              int       `gorm:"column:revision"`
	RowsRead              int       `gorm:"column:rows_read"`
	Proposals             int       `gorm:"column:proposals"`
	AlertsCreated         int       `gorm:"column:alerts_created"`
	AlertsMerged          int       `gorm:"column:alerts_merged"`
	ProposalsDeduplicated int       `gorm:"column:proposals_deduplicated"`
	DurationMs            int64     `gorm:"column:duration_ms"`
	StartedAt             time.Time `gorm:"column:started_at"`
	FinishedAt            time.Time `gorm:"column:finished_at"`
	Error                 *string   `gorm:"column:error"`
}

// RunResult describes one run after it was evaluated and recorded.
type RunResult struct {
	RunID                 string
	Status                RunStatus
	Trigger               Trigger
	WindowStart           time.Time
	WindowEnd             time.Time
	Revision              int
	RowsRead              int
	Proposals             int
	Mode                  RunMode
	AlertsCreated         int
	AlertsMerged          int
	ProposalsDeduplicated int
	DurationMs            int64
	Error                 string
}

// RunSummary is the newest run of a detection, for GET /detections.
type RunSummary struct {
	ID         string
	Status     RunStatus
	Mode       RunMode
	Trigger    Trigger
	Proposals  int
	DurationMs int64 // finished_at - started_at
	StartedAt  time.Time
	FinishedAt time.Time
}

// Progress is where a detection's scheduled windows stand.
type Progress struct {
	LastDone     time.Time // newest window_end of a SCHEDULED run that is OK or a skip record; zero when none
	PendingEnd   time.Time // smallest window_end of a later SCHEDULED run that is neither; zero when none
	Failures     int       // SCHEDULED runs for PendingEnd that are neither OK, a skip record, nor a shutdown interruption
	LastFailedAt time.Time // newest finished_at among those runs; zero when none
}

// progressRow is one row of the ScheduledProgress probe.
type progressRow struct {
	DetectionID  string     `gorm:"column:detection_id"`
	LastDone     *time.Time `gorm:"column:last_done"`
	PendingEnd   *time.Time `gorm:"column:pending_end"`
	Failures     int        `gorm:"column:failures"`
	LastFailedAt *time.Time `gorm:"column:last_failed_at"`
}

// Identity is an alert proposal's coalescing key: the hash and the normalized
// value of every identity field in manifest order.
type Identity struct {
	Hash   string
	Values map[string]*string
}

// Fixture is one window of input records with the proposals it should produce.
type Fixture struct {
	Window   FixtureWindow
	Datasets map[string][]dataset.Record
	Expect   FixtureExpect

	reader windowReader
}

type FixtureWindow struct {
	Start time.Time
	End   time.Time
}

type FixtureExpect struct {
	Proposals []FixtureProposal `json:"proposals"`
}

// FixtureProposal lists only the identity paths, severity, and evidence count
// the fixture expects.
type FixtureProposal struct {
	Identity      map[string]*string `json:"identity"`
	Severity      Severity           `json:"severity"`
	EvidenceCount int                `json:"evidenceCount"`
}

// FixtureResult is the outcome of EvaluateFixture. Differences is empty when
// Passed is true.
type FixtureResult struct {
	Passed      bool
	Differences []string
	Proposals   []Proposal
}

// fixtureFile mirrors the fixture format on disk.
type fixtureFile struct {
	Window   fixtureWindow              `json:"window"`
	Datasets map[string][]fixtureRecord `json:"datasets"`
	Expect   FixtureExpect              `json:"expect"`
}

type fixtureWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// fixtureRecord is one input record. The event's time is also the record's
// event time, so the file never repeats it.
type fixtureRecord struct {
	SourceKey dataset.SourceKey `json:"sourceKey"`
	Event     ocsf.Event        `json:"event"`
}

// windowReader is the boundary between the runner and its two data sources:
// the dataset cache and the in-memory fixture reader.
type windowReader interface {
	ReadWindow(ctx context.Context, datasetName string, start, end time.Time, filter dataset.Filter) iter.Seq2[dataset.Record, error]
}

// rowBudget is the row allowance shared by every input of one run.
type rowBudget struct {
	maxRows int
	rows    atomic.Int64
}

func newRowBudget(maxRows int) *rowBudget {
	return &rowBudget{maxRows: maxRows}
}

func (budget *rowBudget) consume() bool {
	for {
		rows := budget.rows.Load()
		if rows >= int64(budget.maxRows) {
			return false
		}
		if budget.rows.CompareAndSwap(rows, rows+1) {
			return true
		}
	}
}

func (budget *rowBudget) count() int {
	return int(budget.rows.Load())
}

// evaluation is the outcome of one evaluation before persistence. err is set
// for every status other than RunStatusOK. panicked marks a recovered panic,
// whose err keeps the full stack for the run row while clients see only
// PanicMessage.
type evaluation struct {
	status    RunStatus
	proposals []Proposal
	err       error
	panicked  bool
}

// runRow is one detection_runs row.
type runRow struct {
	ID                    string     `gorm:"column:id;default:uuidv7()"`
	DetectionID           string     `gorm:"column:detection_id"`
	DetectionVersion      string     `gorm:"column:detection_version"`
	Status                string     `gorm:"column:status"`
	WindowStart           time.Time  `gorm:"column:window_start"`
	WindowEnd             time.Time  `gorm:"column:window_end"`
	Revision              int        `gorm:"column:revision"`
	RowsRead              int        `gorm:"column:rows_read"`
	Proposals             int        `gorm:"column:proposals"`
	Mode                  string     `gorm:"column:mode"`
	AlertsCreated         int        `gorm:"column:alerts_created"`
	AlertsMerged          int        `gorm:"column:alerts_merged"`
	ProposalsDeduplicated int        `gorm:"column:proposals_deduplicated"`
	Trigger               string     `gorm:"column:trigger"`
	Error                 *string    `gorm:"column:error"`
	StartedAt             time.Time  `gorm:"column:started_at;autoCreateTime:false"`
	FinishedAt            *time.Time `gorm:"column:finished_at;autoCreateTime:false;autoUpdateTime:false"`
}

func (runRow) TableName() string {
	return "detection_runs"
}

// runSummaryRow is one row of the LastRuns probe.
type runSummaryRow struct {
	DetectionID string    `gorm:"column:detection_id"`
	ID          string    `gorm:"column:id"`
	Status      string    `gorm:"column:status"`
	Mode        string    `gorm:"column:mode"`
	Trigger     string    `gorm:"column:trigger"`
	Proposals   int       `gorm:"column:proposals"`
	DurationMs  int64     `gorm:"column:duration_ms"`
	StartedAt   time.Time `gorm:"column:started_at"`
	FinishedAt  time.Time `gorm:"column:finished_at"`
}

// proposalRow is one detection_proposals row.
type proposalRow struct {
	ID             string             `gorm:"column:id;default:uuidv7()"`
	DetectionRunID string             `gorm:"column:detection_run_id"`
	IdentityHash   string             `gorm:"column:identity_hash"`
	Identity       map[string]*string `gorm:"column:identity;serializer:json"`
	Subject        ocsf.Event         `gorm:"column:subject;serializer:json"`
	Summary        string             `gorm:"column:summary"`
	Details        map[string]string  `gorm:"column:details;serializer:json"`
	Severity       string             `gorm:"column:severity"`
	Evidence       []proposalEvidence `gorm:"column:evidence;serializer:json"`
	CreatedAt      *time.Time         `gorm:"column:created_at;autoCreateTime:false;->"`
}

func (proposalRow) TableName() string {
	return "detection_proposals"
}

// proposalEvidence is one evidence jsonb element: the source key and event
// time of a record that triggered the proposal.
type proposalEvidence struct {
	SourceKey dataset.SourceKey `json:"sourceKey"`
	EventTime time.Time         `json:"eventTime"`
}

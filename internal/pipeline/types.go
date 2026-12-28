// Package pipeline runs one configured pipeline window by window: it fetches
// source records, converts them to OCSF, and writes batches into a dataset,
// leaving one run record behind.
package pipeline

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/converter"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/fetcher"
	"gorm.io/gorm"
)

// shortcut: per-process cap on manual runs, so a burst cannot exhaust the
// connection pool; Phase 3 leases and the fair pool replace it
const maxManualRuns = 4

// Runner executes one pipeline at a time against the configured fetchers and
// the dataset store.
type Runner struct {
	Files    config.Files
	Database *gorm.DB
	Store    dataset.Store
	// NewFetcher builds a fetcher for an instance; tests pass a fake.
	NewFetcher func(instance config.FetcherInstance) (fetcher.Fetcher, error)
	Logger     *slog.Logger
}

// RunResult is one pipeline run as the CLI prints it.
type RunResult struct {
	RunID              string
	Status             RunStatus
	Trigger            Trigger
	WindowStart        time.Time
	WindowEnd          time.Time
	RecordsRead        int
	RecordsWritten     int
	RecordsQuarantined int
	RecordsUnmapped    int
	RecordsLate        int
	Truncated          bool
	Warnings           []string
	Error              string
}

// RunStatus is the outcome stored on a run record.
type RunStatus string

const (
	StatusRunning  RunStatus = "RUNNING"
	StatusOK       RunStatus = "OK"
	StatusPartial  RunStatus = "PARTIAL"
	StatusFailed   RunStatus = "FAILED"
	StatusTimedOut RunStatus = "TIMED_OUT"
	StatusCanceled RunStatus = "CANCELED"
	StatusSkipped  RunStatus = "SKIPPED"
)

// Trigger says what chose a run's window.
type Trigger string

const (
	TriggerScheduled Trigger = "SCHEDULED"
	TriggerManual    Trigger = "MANUAL"
)

// Window is a half-open fetch-time range [Start, End).
type Window struct {
	Start time.Time
	End   time.Time
}

// RunOptions: the zero value is today's scheduled run.
type RunOptions struct {
	RunID  string    // optional preassigned run id (a uuidv7 from the database)
	Window *Window   // explicit window: a manual backfill run
	Lock   *sql.Conn // connection already holding the pipeline lock; the caller releases it
}

var (
	ErrUnknownPipeline   = errors.New("unknown pipeline")
	ErrRunInProgress     = errors.New("another run of this pipeline is in progress")
	ErrManualRunCapacity = errors.New("too many manual runs in progress; try again later")
	ErrServerShutdown    = errors.New("interrupted by server shutdown")
)

// WindowError is a manual window the pipeline cannot run; Message is safe to
// return to the client.
type WindowError struct {
	Message string
}

func (failure WindowError) Error() string {
	return failure.Message
}

// RunSummary is the newest run of a pipeline, for GET /pipelines.
type RunSummary struct {
	ID             string
	Status         RunStatus
	Trigger        Trigger
	RecordsWritten int
	StartedAt      time.Time
	FinishedAt     *time.Time
}

// lastRunRow is one row of the newest-run probe.
type lastRunRow struct {
	ID             string     `gorm:"column:id"`
	PipelineID     string     `gorm:"column:pipeline_id"`
	Status         string     `gorm:"column:status"`
	Trigger        string     `gorm:"column:trigger"`
	RecordsWritten int        `gorm:"column:records_written"`
	StartedAt      time.Time  `gorm:"column:started_at"`
	FinishedAt     *time.Time `gorm:"column:finished_at"`
}

// lastScheduledRow is one row of the newest-scheduled-run probe.
type lastScheduledRow struct {
	PipelineID string    `gorm:"column:pipeline_id"`
	StartedAt  time.Time `gorm:"column:started_at"`
}

// ManualRuns starts manual backfill runs in the background and owns their
// lifetime: one per pipeline across replicas, canceled only by Shutdown.
type ManualRuns struct {
	Runner *Runner

	runContext context.Context
	cancel     context.CancelCauseFunc
	waiter     sync.WaitGroup
	mutex      sync.Mutex
	running    int
	shutdown   bool
}

// runRow is one pipeline_runs row.
type runRow struct {
	ID                 string          `gorm:"column:id;default:uuidv7()"`
	PipelineID         string          `gorm:"column:pipeline_id"`
	Dataset            string          `gorm:"column:dataset"`
	Status             string          `gorm:"column:status"`
	Trigger            string          `gorm:"column:trigger;default:SCHEDULED"`
	WindowStart        *time.Time      `gorm:"column:window_start"`
	WindowEnd          *time.Time      `gorm:"column:window_end"`
	GapStart           *time.Time      `gorm:"column:gap_start"`
	GapEnd             *time.Time      `gorm:"column:gap_end"`
	RecordsRead        int             `gorm:"column:records_read"`
	RecordsWritten     int             `gorm:"column:records_written"`
	RecordsQuarantined int             `gorm:"column:records_quarantined"`
	RecordsUnmapped    int             `gorm:"column:records_unmapped"`
	RecordsLate        int             `gorm:"column:records_late_beyond_retention"`
	BatchesCommitted   int             `gorm:"column:batches_committed"`
	Truncated          bool            `gorm:"column:truncated"`
	RenderedQueryHash  *string         `gorm:"column:rendered_query_hash"`
	FetchErrors        []fetchErrorRow `gorm:"column:fetch_errors;serializer:json"`
	Warnings           []string        `gorm:"column:warnings;serializer:json"`
	Error              *string         `gorm:"column:error"`
	StartedAt          time.Time       `gorm:"column:started_at;default:now();autoCreateTime:false;->"`
	FinishedAt         *time.Time      `gorm:"column:finished_at"`
	Version            int             `gorm:"column:version;default:1"`
}

func (runRow) TableName() string {
	return "pipeline_runs"
}

// fetchErrorRow is one fetch_errors element: a sanitized code, message and
// retryable flag, never payload content.
type fetchErrorRow struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

// runWindow is one half-open fetch-time window, with the backlog range that
// max_catch_up skipped, if any.
type runWindow struct {
	Start time.Time
	End   time.Time
	Gap   *fetchGap
}

// runStart is the state of a run after its row is inserted: the run result,
// the window to fetch, the fetch watermark it started from, and the database
// clock reading.
type runStart struct {
	result    RunResult
	window    runWindow
	watermark time.Time
	now       time.Time
}

// fetchGap is the part of a backlog beyond max_catch_up that a run skips.
type fetchGap struct {
	Start time.Time
	End   time.Time
}

// phaseOnePipeline is one pipeline resolved to the Phase 1 runner shape.
type phaseOnePipeline struct {
	Step      config.FetcherStep
	Processor config.Processor
	Output    config.Output
	Dataset   string
}

// runBatch is the converted part of a fetch that the next commit writes.
type runBatch struct {
	records       []dataset.Record
	quarantined   []dataset.QuarantinedRecord
	counts        converter.Counts
	lastFetchTime time.Time
}

// read is the number of source records the batch has processed, whatever
// their outcome.
func (batch runBatch) read() int {
	return batch.counts.Converted + batch.counts.Quarantined +
		batch.counts.Unmapped + batch.counts.LateBeyondRetention
}

// quarantineError stops a run whose batch is too broken to store.
type quarantineError struct {
	quarantined int
	total       int
}

func (failure *quarantineError) Error() string {
	return fmt.Sprintf("quarantine ratio exceeded: %d of %d", failure.quarantined, failure.total)
}

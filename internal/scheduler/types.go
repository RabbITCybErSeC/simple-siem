// Package scheduler runs the interval loop that starts due pipelines,
// detection windows, and daily maintenance.
package scheduler

import (
	"context"
	"database/sql"
	"log/slog"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/pipeline"
	"gorm.io/gorm"
)

// shortcut: fixed values until the Phase 3 scheduler (leases, fair pool) replaces this loop.
const (
	tickInterval      = 15 * time.Second
	maxConcurrentWork = 4 // pinned connections stay well under the pool of 20
	maxWindowsPerTick = 12
	maxFailedAttempts = 3
	maintenanceRetry  = time.Hour
	replicaLockKey    = "scheduler:interval"
)

// Dependencies is what the loop needs from the process.
type Dependencies struct {
	Database   *gorm.DB
	Files      config.Files
	Registry   detection.Registry
	Store      dataset.Store
	Pipelines  *pipeline.Runner
	Detections *detection.Runner
	Logger     *slog.Logger
}

// Loop runs due pipelines, detection windows, and daily maintenance.
type Loop struct {
	dependencies Dependencies

	tickMutex      sync.Mutex // one tick at a time; Shutdown takes it before releasing the lock
	lockConnection *sql.Conn  // holds the replica lock while this replica runs ticks

	mutex                  sync.Mutex
	running                map[string]bool // item keys: "pipeline:<id>", "detection:<id>", "maintenance"
	stopped                bool
	lastMaintenanceAttempt time.Time
	detectionCursor        string // last detection id that got a slot; the next tick starts after it

	slots       chan struct{} // capacity maxConcurrentWork
	waiter      sync.WaitGroup
	stopContext context.Context // canceled when Shutdown starts: detection items stop between windows
	stop        context.CancelFunc
	workContext context.Context // canceled with pipeline.ErrServerShutdown at the shutdown deadline
	cancelWork  context.CancelCauseFunc
}

// maintenanceTotals accumulates what one maintenance run deleted.
type maintenanceTotals struct {
	proposals     int64
	detectionRuns int64
	pipelineRuns  int64
	datasets      map[string]dataset.ExpireResult
}

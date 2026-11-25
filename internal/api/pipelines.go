package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/pipeline"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const codeRunInProgress = "RUN_IN_PROGRESS"

type pipelineListResponse struct {
	Data []pipelineItem `json:"data"`
}

type pipelineItem struct {
	ID             string           `json:"id"`
	Schedule       pipelineSchedule `json:"schedule"`
	Dataset        string           `json:"dataset"`
	FetchWatermark *string          `json:"fetchWatermark"`
	LastRun        *pipelineRunItem `json:"lastRun"`
	Consumers      []string         `json:"consumers"`
}

type pipelineSchedule struct {
	Every       *string `json:"every"`
	IngestDelay string  `json:"ingestDelay"`
}

type pipelineRunItem struct {
	ID          string  `json:"id"`
	Status      string  `json:"status"`
	Trigger     string  `json:"trigger"`
	RecordCount int     `json:"recordCount"`
	StartedAt   string  `json:"startedAt"`
	FinishedAt  *string `json:"finishedAt"`
}

type pipelineRunRequest struct {
	Window           *runWindowRequest `json:"window"`
	Variables        json.RawMessage   `json:"variables"`
	AdvanceWatermark *bool             `json:"advanceWatermark"`
}

type pipelineRunResponse struct {
	RunID      string            `json:"runId"`
	PipelineID string            `json:"pipelineId"`
	Window     runWindowResponse `json:"window"`
}

type runWindowResponse struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type pipelineHandler struct {
	files      config.Files
	registry   detection.Registry
	datasets   dataset.Store
	runner     *pipeline.Runner
	manualRuns *pipeline.ManualRuns
	auditDB    *gorm.DB
	logger     *slog.Logger
}

func newPipelineHandler(dependencies Dependencies) pipelineHandler {
	// Reads need only the files; manual runs bring the runner that owns them.
	runner := &pipeline.Runner{Files: dependencies.Files}
	if dependencies.ManualRuns != nil {
		runner = dependencies.ManualRuns.Runner
	}
	return pipelineHandler{
		files:      dependencies.Files,
		registry:   dependencies.Registry,
		datasets:   dependencies.Datasets,
		runner:     runner,
		manualRuns: dependencies.ManualRuns,
		auditDB:    dependencies.AuditDatabase,
		logger:     dependencies.Logger,
	}
}

func (handler pipelineHandler) list(c *gin.Context) {
	if _, ok := allowedQuery(c); !ok {
		return
	}
	items, err := handler.items(c.Request.Context())
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusOK, pipelineListResponse{Data: items})
}

func (handler pipelineHandler) get(c *gin.Context) {
	if _, ok := allowedQuery(c); !ok {
		return
	}
	configured, found := handler.pipeline(c.Param("pipelineId"))
	if !found {
		writeError(c, http.StatusNotFound, codeNotFound, "pipeline not found")
		return
	}
	lastRuns, err := pipeline.LastRuns(c.Request.Context(), handler.auditDB, []string{configured.ID})
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	watermarks, err := handler.datasets.Watermarks(c.Request.Context(),
		pipelineDatasets([]config.Pipeline{configured}))
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusOK, handler.item(configured, lastRuns[configured.ID], watermarks))
}

func (handler pipelineHandler) run(c *gin.Context) {
	configured, found := handler.pipeline(c.Param("pipelineId"))
	if !found {
		writeError(c, http.StatusNotFound, codeNotFound, "pipeline not found")
		return
	}
	var request pipelineRunRequest
	if !decodeJSONBody(c, &request) {
		return
	}
	if request.Variables != nil {
		invalidParameter(c, "variables")
		return
	}
	if request.AdvanceWatermark != nil && *request.AdvanceWatermark {
		invalidParameter(c, "advanceWatermark")
		return
	}
	start, end, ok := parseRunWindow(c, request.Window)
	if !ok {
		return
	}

	event := audit.Event{
		EventName:     "simple_siem.pipeline.run_requested",
		EventCategory: "PIPELINE",
		EventOutcome:  "SUCCESS",
		TargetType:    "PIPELINE",
		TargetID:      configured.ID,
		Action:        "run",
		Changes: map[string]any{
			"runId":       "",
			"windowStart": formatInstant(start),
			"windowEnd":   formatInstant(end),
		},
	}
	runID, err := handler.manualRuns.Start(c.Request.Context(), configured.ID,
		pipeline.Window{Start: start, End: end},
		func(runID string) error {
			event.Changes["runId"] = runID
			return recordUserAudit(c, handler.auditDB, event)
		})
	if err != nil {
		writePipelineRunError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusAccepted, pipelineRunResponse{
		RunID:      runID,
		PipelineID: configured.ID,
		Window: runWindowResponse{
			Start: formatInstant(start),
			End:   formatInstant(end),
		},
	})
}

// items builds every pipeline item in id order. The configured pipelines are
// already sorted by id.
func (handler pipelineHandler) items(ctx context.Context) ([]pipelineItem, error) {
	ids := make([]string, len(handler.files.Pipelines))
	for index, configured := range handler.files.Pipelines {
		ids[index] = configured.ID
	}
	lastRuns, err := pipeline.LastRuns(ctx, handler.auditDB, ids)
	if err != nil {
		return nil, err
	}
	watermarks, err := handler.datasets.Watermarks(ctx, pipelineDatasets(handler.files.Pipelines))
	if err != nil {
		return nil, err
	}
	items := make([]pipelineItem, 0, len(handler.files.Pipelines))
	for _, configured := range handler.files.Pipelines {
		items = append(items, handler.item(configured, lastRuns[configured.ID], watermarks))
	}
	return items, nil
}

// pipelineDatasets lists the distinct datasets the given pipelines write.
func pipelineDatasets(pipelines []config.Pipeline) []string {
	distinct := make(map[string]bool, len(pipelines))
	for _, configured := range pipelines {
		for datasetName := range configured.Outputs {
			distinct[datasetName] = true
		}
	}
	return slices.Sorted(maps.Keys(distinct))
}

// item composes one pipeline's file definition with its runtime state.
func (handler pipelineHandler) item(configured config.Pipeline,
	lastRun pipeline.RunSummary, watermarks map[string]dataset.Watermark) pipelineItem {
	datasetName := pipelineDataset(configured)
	item := pipelineItem{
		ID: configured.ID,
		Schedule: pipelineSchedule{
			IngestDelay: formatDuration(time.Duration(configured.Schedule.IngestDelay)),
		},
		Dataset:        datasetName,
		FetchWatermark: watermarkPointer(watermarks[datasetName].FetchWatermark),
		Consumers:      handler.registry.Consumers(datasetName),
	}
	if configured.Schedule.Every != 0 {
		every := formatDuration(time.Duration(configured.Schedule.Every))
		item.Schedule.Every = &every
	}
	if lastRun.ID != "" {
		item.LastRun = &pipelineRunItem{
			ID:          lastRun.ID,
			Status:      string(lastRun.Status),
			Trigger:     string(lastRun.Trigger),
			RecordCount: lastRun.RecordsWritten,
			StartedAt:   formatInstant(lastRun.StartedAt),
		}
		if lastRun.FinishedAt != nil {
			finishedAt := formatInstant(*lastRun.FinishedAt)
			item.LastRun.FinishedAt = &finishedAt
		}
	}
	return item
}

func (handler pipelineHandler) pipeline(pipelineID string) (config.Pipeline, bool) {
	return handler.runner.Pipeline(pipelineID)
}

// pipelineDataset is the name of the pipeline's one Phase 1 output.
func pipelineDataset(pipeline config.Pipeline) string {
	for datasetName := range pipeline.Outputs {
		return datasetName
	}
	return ""
}

// watermarkPointer prints one watermark, null while it is zero.
func watermarkPointer(value time.Time) *string {
	if value.IsZero() {
		return nil
	}
	formatted := formatInstant(value)
	return &formatted
}

// parseRunWindow reads the required RFC 3339 UTC whole-second window.
func parseRunWindow(c *gin.Context, request *runWindowRequest) (time.Time, time.Time, bool) {
	if request == nil {
		invalidParameter(c, "window")
		return time.Time{}, time.Time{}, false
	}
	start, ok := parseRunInstant(request.Start)
	if !ok {
		invalidParameter(c, "window")
		return time.Time{}, time.Time{}, false
	}
	end, ok := parseRunInstant(request.End)
	if !ok || !start.Before(end) {
		invalidParameter(c, "window")
		return time.Time{}, time.Time{}, false
	}
	return start, end, true
}

// parseRunInstant accepts one RFC 3339 timestamp with a zero UTC offset and no
// fractional seconds.
func parseRunInstant(value string) (time.Time, bool) {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil || parsed.Nanosecond() != 0 {
		return time.Time{}, false
	}
	_, offset := parsed.Zone()
	if offset != 0 {
		return time.Time{}, false
	}
	return parsed, true
}

// writePipelineRunError maps a manual-run failure to the route's response.
func writePipelineRunError(c *gin.Context, logger *slog.Logger, err error) {
	var windowError pipeline.WindowError
	switch {
	case errors.As(err, &windowError):
		writeError(c, http.StatusBadRequest, codeValidationError, windowError.Error())
	case errors.Is(err, pipeline.ErrManualRunCapacity):
		writeError(c, http.StatusConflict, codeRunInProgress, err.Error())
	case errors.Is(err, pipeline.ErrRunInProgress):
		writeError(c, http.StatusConflict, codeRunInProgress, err.Error())
	case errors.Is(err, pipeline.ErrUnknownPipeline):
		writeError(c, http.StatusNotFound, codeNotFound, "pipeline not found")
	case errors.Is(err, pipeline.ErrServerShutdown):
		writeError(c, http.StatusConflict, codeStateConflict, "server is shutting down")
	default:
		internalError(c, logger, err)
	}
}

// writeAuditContext bounds an audit write and survives the client
// disconnecting before the record lands.
func writeAuditContext(c *gin.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(c.Request.Context()), permissionDenialTimeout)
}

// recordUserAudit records one user action with the request's actor and client
// details.
func recordUserAudit(c *gin.Context, database *gorm.DB, event audit.Event) error {
	actor := c.MustGet(ActorKey).(auth.Actor)
	client := clientInfo(c)
	event.ActorType = "USER"
	event.ActorID = &actor.UserID
	event.ActorSessionID = &actor.SessionID
	event.RequestID = client.RequestID
	event.SourceIP = client.IP
	auditContext, cancel := writeAuditContext(c)
	defer cancel()
	return audit.Record(database.WithContext(auditContext), event)
}

// formatDuration prints a duration in its largest whole unit.
func formatDuration(value time.Duration) string {
	switch {
	case value%time.Hour == 0:
		return strconv.FormatInt(int64(value/time.Hour), 10) + "h"
	case value%time.Minute == 0:
		return strconv.FormatInt(int64(value/time.Minute), 10) + "m"
	default:
		return strconv.FormatInt(int64(value/time.Second), 10) + "s"
	}
}

// formatInstant prints one stored timestamp the way every runtime route does.
func formatInstant(value time.Time) string {
	return value.UTC().Format(time.RFC3339)
}

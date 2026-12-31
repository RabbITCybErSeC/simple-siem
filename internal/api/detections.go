package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/dataset"
	"github.com/RabbITCybErSeC/simple-siem/internal/detection"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type detectionListResponse struct {
	Data []detectionItem `json:"data"`
}

type detectionItem struct {
	ID                  string            `json:"id"`
	Name                string            `json:"name"`
	Description         string            `json:"description"`
	Owner               string            `json:"owner"`
	Severity            string            `json:"severity"`
	Tags                []string          `json:"tags"`
	Status              string            `json:"status"`
	Health              string            `json:"health"`
	ActiveVersion       string            `json:"activeVersion"`
	Schedule            detectionSchedule `json:"schedule"`
	Inputs              []detectionInput  `json:"inputs"`
	InactiveReason      *string           `json:"inactiveReason"`
	Running             bool              `json:"running"`
	ConsecutiveFailures int               `json:"consecutiveFailures"`
	WindowWatermark     *string           `json:"windowWatermark"`
	LastRun             *detectionRunItem `json:"lastRun"`
	Alerting            detectionAlerting `json:"alerting"`
	RiskDescription     string            `json:"riskDescription"`
	AnalystSteps        []string          `json:"analystSteps"`
	AccessTags          []string          `json:"accessTags"`
}

type detectionSchedule struct {
	Every  *string `json:"every"`
	Window string  `json:"window"`
}

type detectionInput struct {
	Dataset   string  `json:"dataset"`
	Watermark *string `json:"watermark"`
}

type detectionRunItem struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	Mode       string `json:"mode"`
	Trigger    string `json:"trigger"`
	Proposals  int    `json:"proposals"`
	DurationMs int64  `json:"durationMs"`
	StartedAt  string `json:"startedAt"`
	FinishedAt string `json:"finishedAt"`
}

type detectionAlerting struct {
	Mode           string `json:"mode"`
	CoalesceWindow string `json:"coalesceWindow"`
	MaxAlertSpan   string `json:"maxAlertSpan"`
}

type detectionRunRequest struct {
	Window *runWindowRequest `json:"window"`
	Mode   string            `json:"mode"`
}

type detectionRunResponse struct {
	ID                    string  `json:"id"`
	Status                string  `json:"status"`
	Mode                  string  `json:"mode"`
	Trigger               string  `json:"trigger"`
	WindowStart           string  `json:"windowStart"`
	WindowEnd             string  `json:"windowEnd"`
	Revision              int     `json:"revision"`
	RowsRead              int     `json:"rowsRead"`
	Proposals             int     `json:"proposals"`
	AlertsCreated         int     `json:"alertsCreated"`
	AlertsMerged          int     `json:"alertsMerged"`
	ProposalsDeduplicated int     `json:"proposalsDeduplicated"`
	DurationMs            int64   `json:"durationMs"`
	Error                 *string `json:"error"`
}

type fixtureTestResponse struct {
	Passed      bool                      `json:"passed"`
	Differences []string                  `json:"differences"`
	Proposals   []fixtureProposalResponse `json:"proposals"`
}

type fixtureProposalResponse struct {
	Subject  ocsf.Event        `json:"subject"`
	Summary  string            `json:"summary"`
	Details  map[string]string `json:"details"`
	Severity string            `json:"severity"`
	Evidence []fixtureEvidence `json:"evidence"`
}

type fixtureEvidence struct {
	SourceKey dataset.SourceKey `json:"sourceKey"`
	EventTime string            `json:"eventTime"`
}

// shortcut: per-process cap on synchronous detection work; Phase 3
// simple-siem-tc3 removes the long run transaction.
const maxManualDetectionWork = 2

// Messages the manual detection routes return instead of raw internals.
const (
	detectionCapacityMessage = "too many detection runs in progress; try again later"
	detectionEvaluateMessage = "detection evaluation failed"
)

type detectionHandler struct {
	registry     detection.Registry
	ids          []string
	datasets     dataset.Store
	runner       *detection.Runner
	auditDB      *gorm.DB
	auth         *auth.Service
	writeTimeout time.Duration
	logger       *slog.Logger
	slots        chan struct{}
}

func newDetectionHandler(dependencies Dependencies) detectionHandler {
	return detectionHandler{
		registry:     dependencies.Registry,
		ids:          slices.Sorted(maps.Keys(dependencies.Registry.Manifests)),
		datasets:     dependencies.Datasets,
		runner:       dependencies.Detections,
		auditDB:      dependencies.AuditDatabase,
		auth:         dependencies.Auth,
		writeTimeout: dependencies.WriteTimeout,
		logger:       dependencies.Logger,
		slots:        make(chan struct{}, maxManualDetectionWork),
	}
}

func (handler detectionHandler) list(c *gin.Context) {
	if _, ok := allowedQuery(c); !ok {
		return
	}
	items, err := handler.items(c.Request.Context())
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusOK, detectionListResponse{Data: items})
}

func (handler detectionHandler) get(c *gin.Context) {
	if _, ok := allowedQuery(c); !ok {
		return
	}
	manifest, found := handler.registry.Manifests[c.Param("detectionId")]
	if !found {
		writeError(c, http.StatusNotFound, codeNotFound, "detection not found")
		return
	}
	ctx := c.Request.Context()
	statuses, err := detection.Statuses(ctx, handler.auditDB, handler.registry)
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	lastRuns, err := detection.LastRuns(ctx, handler.auditDB, []string{manifest.ID})
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	progress, err := detection.ScheduledProgress(ctx, handler.auditDB, []string{manifest.ID})
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	watermarks, err := handler.datasets.Watermarks(ctx,
		detectionDatasets([]config.DetectionManifest{manifest}))
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	item := handler.item(manifest, statuses[manifest.ID], lastRuns[manifest.ID],
		progress[manifest.ID], watermarks)
	c.JSON(http.StatusOK, item)
}

func (handler detectionHandler) run(c *gin.Context) {
	actor := c.MustGet(ActorKey).(auth.Actor)
	manifest, found := handler.registry.Manifests[c.Param("detectionId")]
	if !found {
		writeError(c, http.StatusNotFound, codeNotFound, "detection not found")
		return
	}
	var request detectionRunRequest
	if !decodeJSONBody(c, &request) {
		return
	}
	start, end, ok := parseDetectionRunWindow(c, request.Window, manifest)
	if !ok {
		return
	}
	mode := request.Mode
	if mode == "" {
		mode = "SHADOW"
	}
	if mode != "SHADOW" && mode != "ENABLED" {
		invalidParameter(c, "mode")
		return
	}
	if mode == "ENABLED" && !actor.Can("detection:write") {
		denyPermission(c, handler.auth, handler.logger, actor, "detection:write")
		return
	}
	if handler.rejectLongBudget(c, manifest,
		"budget too long for a synchronous run; use simple-siem detect") {
		return
	}
	if warning, inactive := handler.registry.Inactive[manifest.ID]; inactive {
		writeError(c, http.StatusConflict, codeStateConflict, warning)
		return
	}
	statuses, err := detection.Statuses(c.Request.Context(), handler.auditDB, handler.registry)
	if err != nil {
		internalError(c, handler.logger, err)
		return
	}
	status := statuses[manifest.ID]
	if mode == "ENABLED" && status != string(alerts.RuntimeStatusEnabled) {
		writeError(c, http.StatusConflict, codeStateConflict, "detection is not enabled")
		return
	}
	if !handler.acquireSlot() {
		writeError(c, http.StatusConflict, codeRunInProgress, detectionCapacityMessage)
		return
	}
	defer handler.releaseSlot()

	event := audit.Event{
		EventName:     "simple_siem.detection.run_requested",
		EventCategory: "DETECTION",
		EventOutcome:  "SUCCESS",
		TargetType:    "DETECTION",
		TargetID:      manifest.ID,
		Action:        "run",
		Changes: map[string]any{
			"mode":        mode,
			"windowStart": formatInstant(start),
			"windowEnd":   formatInstant(end),
		},
	}
	if err := recordUserAudit(c, handler.auditDB, event); err != nil {
		internalError(c, handler.logger, err)
		return
	}

	result, err := handler.runner.RunWindow(c.Request.Context(), handler.registry.Registrations[manifest.ID], end,
		detection.RunOptions{Shadow: mode != "ENABLED", NoWait: true})
	if err != nil {
		handler.recordRunRejected(c, manifest.ID, mode, start, end, err)
		writeDetectionRunError(c, handler.logger, err)
		return
	}
	response := detectionRunResponse{
		ID:                    result.RunID,
		Status:                string(result.Status),
		Mode:                  string(result.Mode),
		Trigger:               string(result.Trigger),
		WindowStart:           formatInstant(result.WindowStart),
		WindowEnd:             formatInstant(result.WindowEnd),
		Revision:              result.Revision,
		RowsRead:              result.RowsRead,
		Proposals:             result.Proposals,
		AlertsCreated:         result.AlertsCreated,
		AlertsMerged:          result.AlertsMerged,
		ProposalsDeduplicated: result.ProposalsDeduplicated,
		DurationMs:            result.DurationMs,
	}
	if result.Error != "" {
		sanitized := sanitizeDetectionError(result.Error)
		response.Error = &sanitized
	}
	c.JSON(http.StatusOK, response)
}

// sanitizeDetectionError keeps the documented budget, timeout, and shutdown
// messages and hides everything a detection's own code produced: clients get no
// raw evaluation errors or Go stack frames. The full text stays in the run row
// and the logs.
func sanitizeDetectionError(message string) string {
	switch {
	case strings.HasPrefix(message, "panic:"):
		return detection.PanicMessage
	case strings.Contains(message, "budget exceeded"),
		strings.Contains(message, "timed out"),
		message == detection.ErrServerShutdown.Error():
		return message
	default:
		return detectionEvaluateMessage
	}
}

// acquireSlot reserves one synchronous detection slot without waiting.
func (handler detectionHandler) acquireSlot() bool {
	select {
	case handler.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (handler detectionHandler) releaseSlot() {
	<-handler.slots
}

// rejectLongBudget answers 409 when a synchronous run of the manifest could
// outlive the write timeout, and reports whether it rejected.
func (handler detectionHandler) rejectLongBudget(c *gin.Context, manifest config.DetectionManifest, message string) bool {
	if detection.RunBound(manifest)+5*time.Second <= handler.writeTimeout {
		return false
	}
	writeError(c, http.StatusConflict, codeStateConflict, message)
	return true
}

// parseDetectionRunWindow checks the posted window against the manifest size.
func parseDetectionRunWindow(c *gin.Context, request *runWindowRequest,
	manifest config.DetectionManifest) (time.Time, time.Time, bool) {
	start, end, ok := parseRunWindow(c, request)
	if !ok {
		return time.Time{}, time.Time{}, false
	}
	if end.Sub(start) != time.Duration(manifest.Window.Size) {
		invalidParameter(c, "window")
		return time.Time{}, time.Time{}, false
	}
	return start, end, true
}

// writeDetectionRunError maps a runner failure to the route's response.
func writeDetectionRunError(c *gin.Context, logger *slog.Logger, err error) {
	switch {
	case errors.Is(err, detection.ErrRunInProgress):
		writeError(c, http.StatusConflict, codeRunInProgress, err.Error())
	case errors.Is(err, detection.ErrInputNotReady), errors.Is(err, detection.ErrDetectionInactive):
		writeError(c, http.StatusConflict, codeStateConflict, err.Error())
	case errors.Is(err, detection.ErrInvalidWindow):
		writeError(c, http.StatusBadRequest, codeValidationError, err.Error())
	case errors.Is(err, detection.ErrUnknownDetection):
		writeError(c, http.StatusNotFound, codeNotFound, "detection not found")
	default:
		internalError(c, logger, err)
	}
}

// recordRunRejected audits a run the runner refused without writing a run row.
// A failure to record it does not change the response.
func (handler detectionHandler) recordRunRejected(c *gin.Context, detectionID, mode string,
	start, end time.Time, err error) {
	var outcome, reason string
	switch {
	case errors.Is(err, detection.ErrRunInProgress):
		outcome, reason = "SKIPPED", "RUN_IN_PROGRESS"
	case errors.Is(err, detection.ErrInputNotReady):
		outcome, reason = "VALIDATION_FAILED", "INPUT_NOT_READY"
	case errors.Is(err, detection.ErrDetectionInactive):
		outcome, reason = "VALIDATION_FAILED", "INACTIVE"
	case errors.Is(err, detection.ErrInvalidWindow):
		outcome, reason = "VALIDATION_FAILED", "INVALID_WINDOW"
	default:
		return
	}
	event := audit.Event{
		EventName:     "simple_siem.detection.run_rejected",
		EventCategory: "DETECTION",
		EventOutcome:  outcome,
		TargetType:    "DETECTION",
		TargetID:      detectionID,
		Action:        "run",
		Changes: map[string]any{
			"mode":        mode,
			"windowStart": formatInstant(start),
			"windowEnd":   formatInstant(end),
			"reason":      reason,
		},
	}
	if auditErr := recordUserAudit(c, handler.auditDB, event); auditErr != nil {
		handler.logger.Error("record the rejected detection run", "detection", detectionID, "error", auditErr)
	}
}

func (handler detectionHandler) test(c *gin.Context) {
	manifest, found := handler.registry.Manifests[c.Param("detectionId")]
	if !found {
		writeError(c, http.StatusNotFound, codeNotFound, "detection not found")
		return
	}
	if handler.rejectLongBudget(c, manifest,
		"budget too long for a synchronous run; use simple-siem detect --fixture") {
		return
	}
	if !handler.acquireSlot() {
		writeError(c, http.StatusConflict, codeRunInProgress, detectionCapacityMessage)
		return
	}
	defer handler.releaseSlot()

	body := http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
	data, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(c, http.StatusBadRequest, codeValidationError, "request body too large")
			return
		}
		writeError(c, http.StatusBadRequest, codeValidationError, "invalid request body")
		return
	}
	fixture, err := detection.ParseFixture(data)
	if err != nil {
		if errors.Is(err, detection.ErrFixtureInvalid) {
			writeError(c, http.StatusBadRequest, codeValidationError, err.Error())
			return
		}
		internalError(c, handler.logger, err)
		return
	}
	result, err := detection.EvaluateFixtureData(handler.registry.Registrations[manifest.ID], manifest, fixture)
	if err != nil {
		if errors.Is(err, detection.ErrFixtureInvalid) {
			writeError(c, http.StatusBadRequest, codeValidationError, err.Error())
			return
		}
		internalError(c, handler.logger, err)
		return
	}

	response := fixtureTestResponse{
		Passed:      result.Passed,
		Differences: result.Differences,
		Proposals:   make([]fixtureProposalResponse, 0, len(result.Proposals)),
	}
	if response.Differences == nil {
		response.Differences = []string{}
	}
	for _, proposal := range result.Proposals {
		evidence := make([]fixtureEvidence, 0, len(proposal.Evidence))
		for _, item := range proposal.Evidence {
			evidence = append(evidence, fixtureEvidence{
				SourceKey: item.SourceKey,
				EventTime: formatInstant(item.EventTime),
			})
		}
		response.Proposals = append(response.Proposals, fixtureProposalResponse{
			Subject:  alerts.Redact(proposal.Subject),
			Summary:  proposal.Summary,
			Details:  alerts.RedactDetails(proposal.Details),
			Severity: string(proposal.Severity),
			Evidence: evidence,
		})
	}
	c.JSON(http.StatusOK, response)
}

// items builds every detection item in id order.
func (handler detectionHandler) items(ctx context.Context) ([]detectionItem, error) {
	manifests := make([]config.DetectionManifest, 0, len(handler.ids))
	for _, id := range handler.ids {
		manifests = append(manifests, handler.registry.Manifests[id])
	}
	statuses, err := detection.Statuses(ctx, handler.auditDB, handler.registry)
	if err != nil {
		return nil, err
	}
	lastRuns, err := detection.LastRuns(ctx, handler.auditDB, handler.ids)
	if err != nil {
		return nil, err
	}
	progress, err := detection.ScheduledProgress(ctx, handler.auditDB, handler.ids)
	if err != nil {
		return nil, err
	}
	watermarks, err := handler.datasets.Watermarks(ctx, detectionDatasets(manifests))
	if err != nil {
		return nil, err
	}
	items := make([]detectionItem, 0, len(handler.ids))
	for _, id := range handler.ids {
		item := handler.item(handler.registry.Manifests[id], statuses[id], lastRuns[id],
			progress[id], watermarks)
		items = append(items, item)
	}
	return items, nil
}

// detectionDatasets lists the distinct datasets the given detections read.
func detectionDatasets(manifests []config.DetectionManifest) []string {
	distinct := make(map[string]bool, len(manifests))
	for _, manifest := range manifests {
		for _, input := range manifest.Inputs {
			distinct[input.Dataset] = true
		}
	}
	return slices.Sorted(maps.Keys(distinct))
}

// item composes one detection's manifest, runtime status, and inputs.
func (handler detectionHandler) item(manifest config.DetectionManifest,
	status string, lastRun detection.RunSummary, progress detection.Progress,
	watermarks map[string]dataset.Watermark) detectionItem {
	_, inactive := handler.registry.Inactive[manifest.ID]
	windowWatermark := detectionWindowWatermark(inactive, manifest, watermarks)
	item := detectionItem{
		ID:                  manifest.ID,
		Name:                manifest.Name,
		Description:         manifest.Description,
		Owner:               manifest.Owner,
		Severity:            manifest.Severity,
		Tags:                nonNilStrings(manifest.Tags),
		Status:              status,
		Health:              detectionHealth(inactive, windowWatermark, progress),
		ActiveVersion:       manifest.Version,
		ConsecutiveFailures: progress.Failures,
		WindowWatermark:     windowWatermark,
		RiskDescription:     manifest.RiskDescription,
		AnalystSteps:        nonNilStrings(manifest.AnalystSteps),
		AccessTags:          nonNilStrings(manifest.AccessTags),
		Schedule: detectionSchedule{
			Window: formatDuration(time.Duration(manifest.Window.Size)),
		},
		Alerting: detectionAlerting{
			Mode:           manifest.Alerting.Mode,
			CoalesceWindow: formatDuration(time.Duration(manifest.Alerting.CoalesceWindow)),
			MaxAlertSpan:   formatDuration(time.Duration(manifest.Alerting.MaxAlertSpan)),
		},
	}
	if handler.runner != nil {
		item.Running = handler.runner.IsRunning(manifest.ID)
	}
	if manifest.Window.Every != 0 {
		every := formatDuration(time.Duration(manifest.Window.Every))
		item.Schedule.Every = &every
	}
	if warning, inactive := handler.registry.Inactive[manifest.ID]; inactive {
		item.InactiveReason = &warning
	}
	item.Inputs = make([]detectionInput, 0, len(manifest.Inputs))
	for _, input := range manifest.Inputs {
		item.Inputs = append(item.Inputs, detectionInput{
			Dataset:   input.Dataset,
			Watermark: watermarkPointer(watermarks[input.Dataset].DatasetWatermark),
		})
	}
	if lastRun.ID != "" {
		item.LastRun = &detectionRunItem{
			ID:         lastRun.ID,
			Status:     string(lastRun.Status),
			Mode:       string(lastRun.Mode),
			Trigger:    string(lastRun.Trigger),
			Proposals:  lastRun.Proposals,
			DurationMs: lastRun.DurationMs,
			StartedAt:  formatInstant(lastRun.StartedAt),
			FinishedAt: formatInstant(lastRun.FinishedAt),
		}
	}
	return item
}

// nonNilStrings keeps manifest lists as JSON arrays when a manifest omits them.
func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

// detectionHealth reports input readiness and scheduled failures separately
// from the configured mode and the last run result.
func detectionHealth(inactive bool, windowWatermark *string, progress detection.Progress) string {
	if inactive || windowWatermark == nil {
		return "WAITING_FOR_INPUT"
	}
	if progress.Failures > 0 {
		return "FAILING"
	}
	return "OK"
}

// detectionWindowWatermark is the smallest input watermark, the point through
// which every input is ready.
func detectionWindowWatermark(inactive bool, manifest config.DetectionManifest,
	watermarks map[string]dataset.Watermark) *string {
	if inactive {
		return nil
	}
	var ready time.Time
	for _, input := range manifest.Inputs {
		watermark := watermarks[input.Dataset].DatasetWatermark
		if watermark.IsZero() {
			return nil
		}
		if ready.IsZero() || watermark.Before(ready) {
			ready = watermark
		}
	}
	if ready.IsZero() {
		return nil
	}
	formatted := formatInstant(ready)
	return &formatted
}

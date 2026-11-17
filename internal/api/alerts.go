package api

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"github.com/gin-gonic/gin"
)

// alertListQueryNames are the documented parameters of GET /alerts.
var alertListQueryNames = []string{
	"status", "severity", "detection", "outcome", "q", "from", "to",
	"timeField", "sort", "limit", "cursor",
}

// alertCaseQueryNames are case-list parameters the alert list rejects by name,
// so a client learns they are not alert concepts instead of getting a silent
// no-op.
var alertCaseQueryNames = []string{"scope", "assignee", "tag"}

// alertHandler serves the read-only alert routes.
type alertHandler struct {
	reader *alerts.Reader
	logger *slog.Logger
}

func (handler alertHandler) list(c *gin.Context) {
	filter, ok := parseAlertFilter(c)
	if !ok {
		return
	}
	page, err := handler.reader.List(c.Request.Context(), filter)
	if err != nil {
		writeAlertError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusOK, cursorListResponse[alerts.AlertSummary]{
		Data:       emptyIfNil(page.Items),
		Pagination: newCursorPagination(page.Limit, page.NextCursor),
	})
}

func (handler alertHandler) detail(c *gin.Context) {
	alertID, ok := pathUUID(c, "alertId", "alert not found")
	if !ok {
		return
	}
	detail, err := handler.reader.Get(c.Request.Context(), alertID)
	if err != nil {
		writeAlertError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusOK, detail)
}

func (handler alertHandler) occurrences(c *gin.Context) {
	limit, cursor, ok := parseAlertPagination(c)
	if !ok {
		return
	}
	alertID, ok := pathUUID(c, "alertId", "alert not found")
	if !ok {
		return
	}
	page, err := handler.reader.Occurrences(c.Request.Context(), alertID, limit, cursor)
	if err != nil {
		writeAlertError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusOK, cursorListResponse[alerts.Occurrence]{
		Data:       emptyIfNil(page.Items),
		Pagination: newCursorPagination(page.Limit, page.NextCursor),
	})
}

func (handler alertHandler) evidence(c *gin.Context) {
	limit, cursor, ok := parseAlertPagination(c)
	if !ok {
		return
	}
	alertID, ok := pathUUID(c, "alertId", "alert not found")
	if !ok {
		return
	}
	page, err := handler.reader.Evidence(c.Request.Context(), alertID, limit, cursor)
	if err != nil {
		writeAlertError(c, handler.logger, err)
		return
	}
	c.JSON(http.StatusOK, cursorListResponse[alerts.EvidenceItem]{
		Data:       emptyIfNil(page.Items),
		Pagination: newCursorPagination(page.Limit, page.NextCursor),
	})
}

// parseAlertFilter checks the list's query parameters and builds the filter.
// The reader validates the filter values it owns.
func parseAlertFilter(c *gin.Context) (alerts.ListFilter, bool) {
	allowed := slices.Concat(alertListQueryNames, alertCaseQueryNames)
	query, ok := allowedQuery(c, allowed...)
	if !ok {
		return alerts.ListFilter{}, false
	}
	for _, name := range allowed {
		if len(query[name]) > 1 {
			invalidParameter(c, name)
			return alerts.ListFilter{}, false
		}
	}
	for _, name := range alertCaseQueryNames {
		if query.Has(name) {
			invalidParameter(c, name)
			return alerts.ListFilter{}, false
		}
	}

	var filter alerts.ListFilter
	var parsed bool
	if filter.Statuses, parsed = csvParameter(c, query, "status"); !parsed {
		return alerts.ListFilter{}, false
	}
	if filter.Severities, parsed = csvParameter(c, query, "severity"); !parsed {
		return alerts.ListFilter{}, false
	}
	if filter.DetectionIDs, parsed = csvParameter(c, query, "detection"); !parsed {
		return alerts.ListFilter{}, false
	}
	if filter.Outcomes, parsed = csvParameter(c, query, "outcome"); !parsed {
		return alerts.ListFilter{}, false
	}

	filter.Query = query.Get("q")
	filter.TimeField = query.Get("timeField")
	filter.Sort = query.Get("sort")
	filter.Cursor = query.Get("cursor")
	if query.Has("limit") {
		limit, err := strconv.Atoi(query.Get("limit"))
		if err != nil {
			invalidParameter(c, "limit")
			return alerts.ListFilter{}, false
		}
		filter.Limit = &limit
	}

	// One now anchors both bounds, so a relative range is never a second wide.
	now := time.Now()
	if query.Has("from") {
		filter.FromExpression = query.Get("from")
		from, err := paging.ParseTime(filter.FromExpression, now)
		if err != nil {
			invalidParameter(c, "from")
			return alerts.ListFilter{}, false
		}
		filter.From = &from
	}
	if query.Has("to") {
		filter.ToExpression = query.Get("to")
		to, err := paging.ParseTime(filter.ToExpression, now)
		if err != nil {
			invalidParameter(c, "to")
			return alerts.ListFilter{}, false
		}
		filter.To = &to
	}
	return filter, true
}

// parseAlertPagination reads the shared limit and cursor of an alert sub-list.
func parseAlertPagination(c *gin.Context) (*int, string, bool) {
	query, ok := allowedQuery(c, "limit", "cursor")
	if !ok {
		return nil, "", false
	}
	for _, name := range []string{"limit", "cursor"} {
		if len(query[name]) > 1 {
			invalidParameter(c, name)
			return nil, "", false
		}
	}

	var limit *int
	if query.Has("limit") {
		parsed, err := strconv.Atoi(query.Get("limit"))
		if err != nil {
			invalidParameter(c, "limit")
			return nil, "", false
		}
		limit = &parsed
	}
	return limit, query.Get("cursor"), true
}

func writeAlertError(c *gin.Context, logger *slog.Logger, err error) {
	var validation paging.ValidationError
	switch {
	case errors.As(err, &validation):
		writeError(c, http.StatusBadRequest, codeValidationError, "invalid "+validation.Parameter)
	case errors.Is(err, paging.ErrInvalidCursor):
		writeError(c, http.StatusBadRequest, codeValidationError, "invalid cursor")
	case errors.Is(err, alerts.ErrAlertNotFound):
		writeError(c, http.StatusNotFound, codeNotFound, "alert not found")
	default:
		internalError(c, logger, err)
	}
}

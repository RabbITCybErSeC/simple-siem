package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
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
	actor := c.MustGet(ActorKey).(auth.Actor)
	page, err := handler.reader.List(c.Request.Context(), actor.UserID, filter)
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
	actor := c.MustGet(ActorKey).(auth.Actor)
	detail, err := handler.reader.Get(c.Request.Context(), actor.UserID, alertID)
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
	actor := c.MustGet(ActorKey).(auth.Actor)
	page, err := handler.reader.Occurrences(c.Request.Context(), actor.UserID, alertID, limit, cursor)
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
	actor := c.MustGet(ActorKey).(auth.Actor)
	page, err := handler.reader.Evidence(c.Request.Context(), actor.UserID, alertID, limit, cursor)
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
	for _, name := range alertCaseQueryNames {
		if c.Request.URL.Query().Has(name) {
			invalidParameter(c, name)
			return alerts.ListFilter{}, false
		}
	}

	query, caseFilter, ok := parseCaseFilter(c, alertListQueryNames...)
	if !ok {
		return alerts.ListFilter{}, false
	}
	filter := alerts.ListFilter{
		Severities:     caseFilter.Severities,
		DetectionIDs:   caseFilter.DetectionIDs,
		Outcomes:       caseFilter.Outcomes,
		Query:          caseFilter.Query,
		FromExpression: caseFilter.FromExpression,
		ToExpression:   caseFilter.ToExpression,
		From:           caseFilter.From,
		To:             caseFilter.To,
		TimeField:      caseFilter.TimeField,
		Sort:           caseFilter.Sort,
		Limit:          caseFilter.Limit,
		Cursor:         caseFilter.Cursor,
	}
	if filter.Statuses, ok = csvParameter(c, query, "status"); !ok {
		return alerts.ListFilter{}, false
	}
	return filter, true
}

// parseAlertPagination reads the shared limit and cursor of an alert sub-list.
func parseAlertPagination(c *gin.Context) (*int, string, bool) {
	_, filter, ok := parseCaseFilter(c, "limit", "cursor")
	if !ok {
		return nil, "", false
	}
	return filter.Limit, filter.Cursor, true
}

func writeAlertError(c *gin.Context, logger *slog.Logger, err error) {
	var validation paging.ValidationError
	switch {
	case errors.As(err, &validation):
		writeError(c, http.StatusBadRequest, codeValidationError, "invalid "+validation.Parameter)
	case errors.Is(err, alerts.ErrAlertNotFound):
		writeError(c, http.StatusNotFound, codeNotFound, "alert not found")
	default:
		internalError(c, logger, err)
	}
}

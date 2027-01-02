package api

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const codeAuditUnavailable = "AUDIT_UNAVAILABLE"

type recoveryRequest struct {
	Reason *string `json:"reason"`
}

// recoveryHandler serves the explicit single-resource administrator recovery
// read routes.
type recoveryHandler struct {
	database *gorm.DB
	auth     *auth.Service
	logger   *slog.Logger
}

func (handler recoveryHandler) caseRead(c *gin.Context) {
	handler.read(c, access.ResourceCase)
}

func (handler recoveryHandler) alertRead(c *gin.Context) {
	handler.read(c, access.ResourceAlert)
}

func (handler recoveryHandler) read(c *gin.Context, resourceType string) {
	actor := c.MustGet(ActorKey).(auth.Actor)
	if !slices.Contains(actor.Roles, auth.RoleAdmin) {
		denyPermission(c, handler.auth, handler.logger, actor, "recovery:admin")
		return
	}
	var request recoveryRequest
	if !decodeJSONBody(c, &request) {
		return
	}
	if request.Reason == nil {
		invalidParameter(c, "reason")
		return
	}
	client := clientInfo(c)
	recoveryActor := access.RecoveryActor{
		UserID:    actor.UserID,
		SessionID: actor.SessionID,
		RequestID: client.RequestID,
		SourceIP:  client.IP,
	}
	var read access.RecoveryRead
	var err error
	switch resourceType {
	case access.ResourceCase:
		read, err = access.RecoverCase(
			c.Request.Context(), handler.database, recoveryActor, c.Param("caseId"), *request.Reason,
		)
	case access.ResourceAlert:
		read, err = access.RecoverAlert(
			c.Request.Context(), handler.database, recoveryActor, c.Param("alertId"), *request.Reason,
		)
	default:
		err = access.ErrRecoveryNotFound
	}
	if err != nil {
		handler.writeError(c, resourceType, err)
		return
	}
	c.JSON(http.StatusOK, read)
}

func (handler recoveryHandler) writeError(c *gin.Context, resourceType string, err error) {
	switch {
	case errors.Is(err, access.ErrInvalidRecoveryReason):
		writeError(c, http.StatusBadRequest, codeValidationError, "invalid reason")
	case errors.Is(err, access.ErrForbidden):
		writeError(c, http.StatusForbidden, codeForbidden, "administrator role required")
	case errors.Is(err, access.ErrRecoveryNotFound):
		if resourceType == access.ResourceAlert {
			writeError(c, http.StatusNotFound, codeNotFound, "alert not found")
		} else {
			writeError(c, http.StatusNotFound, codeNotFound, "case not found")
		}
	case errors.Is(err, access.ErrRecoveryAuditUnavailable):
		handler.logger.Error("recovery audit unavailable",
			"request_id", c.GetString(RequestIDKey),
			"error", err,
		)
		writeError(c, http.StatusServiceUnavailable, codeAuditUnavailable, "recovery audit is unavailable")
	default:
		internalError(c, handler.logger, err)
	}
}

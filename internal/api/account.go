package api

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/gin-gonic/gin"
)

// accountHandler serves the signed-in user's own account routes.
type accountHandler struct {
	service *auth.Service
	logger  *slog.Logger
	policy  originPolicy
}

func (account accountHandler) updateProfile(c *gin.Context) {
	var request updateProfileRequest
	if !decodeJSONBody(c, &request) {
		return
	}
	if request.DisplayName == nil {
		invalidParameter(c, "displayName")
		return
	}
	if request.Version == nil || *request.Version < 1 {
		invalidParameter(c, "version")
		return
	}

	actor := c.MustGet(ActorKey).(auth.Actor)
	updated, err := account.service.UpdateProfile(
		c.Request.Context(), actor, clientInfo(c),
		auth.UpdateProfileRequest{DisplayName: request.DisplayName, Version: *request.Version},
	)
	if err != nil {
		account.writeAccountError(c, err)
		return
	}
	avatarUpdatedAt, err := account.service.AvatarUpdatedAt(c.Request.Context(), actor.UserID)
	if err != nil {
		internalError(c, account.logger, err)
		return
	}
	c.JSON(http.StatusOK, newMeResponse(updated, avatarUpdatedAt, actor.Permissions))
}

func (account accountHandler) getAvatar(c *gin.Context) {
	actor := c.MustGet(ActorKey).(auth.Actor)
	avatar, err := account.service.Avatar(c.Request.Context(), actor)
	if err != nil {
		if errors.Is(err, auth.ErrAvatarNotFound) {
			writeError(c, http.StatusNotFound, codeNotFound, "avatar not found")
			return
		}
		internalError(c, account.logger, err)
		return
	}
	c.Header("Content-Disposition", `inline; filename="avatar.png"`)
	c.Data(http.StatusOK, "image/png", avatar.Image)
}

func (account accountHandler) updateAvatar(c *gin.Context) {
	var request avatarRequest
	if !decodeJSONBodyLimit(c, &request, maxAvatarRequestBytes) {
		return
	}
	if request.Image == nil || *request.Image == "" {
		invalidParameter(c, "image")
		return
	}
	if len(*request.Image) > base64.StdEncoding.EncodedLen(auth.MaxAvatarImageBytes) {
		writeError(c, http.StatusBadRequest, codeValidationError, auth.ErrAvatarTooLarge.Error())
		return
	}
	imageBytes, err := base64.StdEncoding.DecodeString(*request.Image)
	if err != nil {
		writeError(c, http.StatusBadRequest, codeValidationError, auth.ErrAvatarInvalid.Error())
		return
	}

	actor := c.MustGet(ActorKey).(auth.Actor)
	updatedAt, err := account.service.UpdateAvatar(
		c.Request.Context(), actor, clientInfo(c), imageBytes,
	)
	if err != nil {
		account.writeAccountError(c, err)
		return
	}
	user, roles, err := account.service.CurrentUser(c.Request.Context(), actor)
	if err != nil {
		internalError(c, account.logger, err)
		return
	}
	c.JSON(http.StatusOK, newMeResponse(
		auth.UserWithRoles{User: user, Roles: roles},
		&updatedAt,
		actor.Permissions,
	))
}

func (account accountHandler) removeAvatar(c *gin.Context) {
	actor := c.MustGet(ActorKey).(auth.Actor)
	if err := account.service.RemoveAvatar(c.Request.Context(), actor, clientInfo(c)); err != nil {
		account.writeAccountError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (account accountHandler) writeAccountError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		if c.GetString(credentialKey) == credentialCookie {
			clearSessionCookie(c, account.policy)
		}
		abortAuthenticationRequired(c)
	case errors.Is(err, auth.ErrVersionConflict):
		writeError(c, http.StatusConflict, codeVersionConflict, auth.ErrVersionConflict.Error())
	case errors.Is(err, auth.ErrInvalidDisplayName), errors.Is(err, auth.ErrAvatarTooLarge),
		errors.Is(err, auth.ErrAvatarFormat), errors.Is(err, auth.ErrAvatarDimensions),
		errors.Is(err, auth.ErrAvatarInvalid):
		writeError(c, http.StatusBadRequest, codeValidationError, err.Error())
	case errors.Is(err, auth.ErrAvatarNotFound):
		writeError(c, http.StatusNotFound, codeNotFound, "avatar not found")
	default:
		internalError(c, account.logger, err)
	}
}

func (account accountHandler) changePassword(c *gin.Context) {
	var request changePasswordRequest
	if !decodeJSONBody(c, &request) {
		return
	}
	if request.CurrentPassword == nil || request.NewPassword == nil {
		writeError(c, http.StatusBadRequest, codeValidationError, "invalid request body")
		return
	}

	actor := c.MustGet(ActorKey).(auth.Actor)
	_, err := account.service.ChangePassword(
		c.Request.Context(), actor, clientInfo(c), *request.CurrentPassword, *request.NewPassword,
	)
	if err == nil {
		c.Status(http.StatusNoContent)
		return
	}

	var rateLimited auth.RateLimitedError
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		if c.GetString(credentialKey) == credentialCookie {
			clearSessionCookie(c, account.policy)
		}
		abortAuthenticationRequired(c)
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(c, http.StatusBadRequest, codeValidationError, "current password is incorrect")
	case errors.Is(err, auth.ErrPasswordLength):
		writeError(c, http.StatusBadRequest, codeValidationError, err.Error())
	case errors.As(err, &rateLimited):
		retryAfter := max(int(math.Ceil(rateLimited.RetryAfter.Seconds())), 1)
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		writeError(c, http.StatusTooManyRequests, codeRateLimited, "too many failed attempts")
	default:
		internalError(c, account.logger, err)
	}
}

func (account accountHandler) listSessions(c *gin.Context) {
	actor := c.MustGet(ActorKey).(auth.Actor)
	sessions, err := account.service.ListSessions(c.Request.Context(), actor)
	if err != nil {
		internalError(c, account.logger, err)
		return
	}

	data := make([]sessionResponse, 0, len(sessions))
	for _, session := range sessions {
		item := sessionResponse{
			ID:                session.ID,
			CreatedAt:         session.CreatedAt.UTC().Format(time.RFC3339),
			LastUsedAt:        session.LastUsedAt.UTC().Format(time.RFC3339),
			IdleExpiresAt:     session.IdleExpiresAt.UTC().Format(time.RFC3339),
			AbsoluteExpiresAt: session.AbsoluteExpiresAt.UTC().Format(time.RFC3339),
			ClientIP:          session.ClientIP,
			UserAgent:         session.UserAgent,
			AuthProvider:      session.AuthProvider,
			Current:           session.Current,
		}
		data = append(data, item)
	}
	c.JSON(http.StatusOK, sessionListResponse{Data: data})
}

func (account accountHandler) loginHistory(c *gin.Context) {
	query, ok := allowedQuery(c, "page", "pageSize")
	if !ok {
		return
	}
	page, pageSize, ok := parsePagination(c, query, auth.MaxLoginHistoryPageSize)
	if !ok {
		return
	}

	actor := c.MustGet(ActorKey).(auth.Actor)
	records, total, err := account.service.ListLoginHistory(
		c.Request.Context(), actor, page, pageSize,
	)
	if err != nil {
		if errors.Is(err, audit.ErrInvalidPage) {
			invalidParameter(c, "page")
			return
		}
		internalError(c, account.logger, err)
		return
	}

	data := make([]loginHistoryEntryResponse, 0, len(records))
	for _, record := range records {
		data = append(data, loginHistoryEntryResponse{
			ID:        record.ID,
			CreatedAt: record.CreatedAt.UTC().Format(time.RFC3339),
			Outcome:   record.Outcome,
			ClientIP:  record.ClientIP,
			UserAgent: record.UserAgent,
		})
	}
	c.JSON(http.StatusOK, loginHistoryResponse{
		Data:       data,
		Pagination: newPagination(page, pageSize, total),
	})
}

func (account accountHandler) revokeSession(c *gin.Context) {
	sessionID, ok := pathUUID(c, "sessionId", "session not found")
	if !ok {
		return
	}

	actor := c.MustGet(ActorKey).(auth.Actor)
	err := account.service.RevokeSession(c.Request.Context(), actor, clientInfo(c), sessionID)
	if err != nil {
		if errors.Is(err, auth.ErrSessionNotFound) {
			writeError(c, http.StatusNotFound, codeNotFound, "session not found")
			return
		}
		internalError(c, account.logger, err)
		return
	}
	if sessionID == actor.SessionID && c.GetString(credentialKey) == credentialCookie {
		clearSessionCookie(c, account.policy)
	}
	c.Status(http.StatusNoContent)
}

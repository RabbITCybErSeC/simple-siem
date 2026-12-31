package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
)

// ListLoginHistory returns the actor's attributable login outcomes, newest
// first. Attribution uses the stable target user id stored with each event,
// never the mutable email address.
func (service *Service) ListLoginHistory(
	ctx context.Context, actor Actor, page, pageSize int,
) ([]LoginHistoryEntry, int64, error) {
	if pageSize < 1 || pageSize > MaxLoginHistoryPageSize {
		return nil, 0, fmt.Errorf("list login history: pageSize must be between 1 and %d", MaxLoginHistoryPageSize)
	}
	events, total, err := audit.List(ctx, service.database, audit.Filter{
		EventName:  "simple_siem.auth.login",
		Action:     "login",
		TargetType: "USER",
		TargetID:   actor.UserID,
		Outcomes:   []string{"SUCCESS", "FAILED"},
	}, page, pageSize)
	if err != nil {
		if errors.Is(err, audit.ErrInvalidPage) {
			return nil, 0, audit.ErrInvalidPage
		}
		return nil, 0, fmt.Errorf("list login history: %w", err)
	}

	entries := make([]LoginHistoryEntry, 0, len(events))
	for _, event := range events {
		entry := LoginHistoryEntry{
			ID:        event.ID,
			CreatedAt: event.CreatedAt,
			Outcome:   event.EventOutcome,
		}
		if event.SourceIP != nil {
			address := event.SourceIP.String()
			entry.ClientIP = &address
		}
		if raw, ok := event.Changes["userAgent"].(string); ok {
			if sanitized := sanitizeUserAgent(raw); sanitized != "" {
				entry.UserAgent = &sanitized
			}
		}
		entries = append(entries, entry)
	}
	return entries, total, nil
}

// sanitizeUserAgent turns an untrusted header into a bounded, single-line
// display value. Invalid UTF-8 and control characters are dropped rather than
// escaped, and truncation stays on a rune boundary.
func sanitizeUserAgent(userAgent string) string {
	cleaned := strings.ToValidUTF8(userAgent, "")
	cleaned = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, cleaned)
	cleaned = strings.TrimSpace(cleaned)
	if len(cleaned) <= maxUserAgentBytes {
		return cleaned
	}
	truncated := cleaned[:maxUserAgentBytes]
	for !utf8.ValidString(truncated) {
		truncated = truncated[:len(truncated)-1]
	}
	return truncated
}

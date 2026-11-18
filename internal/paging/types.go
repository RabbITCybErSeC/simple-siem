// Package paging holds the list primitives shared by cursor-paginated reads:
// the relative time grammar, keyset cursors bound to a filter hash, LIKE
// escaping, and the request bounds of the list contract.
package paging

import (
	"time"
)

// Limits of every list read.
const (
	DefaultLimit    = 50
	MaxLimit        = 200
	MaxFilterValues = 50
	MaxQueryRunes   = 200
	MaxCursorBytes  = 512
)

// ErrInvalidCursor is returned for a cursor that is malformed, too large, or
// was built for other filters.
var ErrInvalidCursor = ValidationError{Parameter: "cursor", Message: "invalid cursor"}

// ValidationError names the request parameter a rejected input belongs to.
type ValidationError struct {
	Parameter string
	Message   string
}

// CursorKey is a decoded cursor: the sort value and the id tie-breaker.
type CursorKey struct {
	SortValue time.Time
	ID        string
}

// cursorPayload is the JSON a keyset cursor carries.
type cursorPayload struct {
	SortValue string `json:"s"`
	ID        string `json:"i"`
	Filter    string `json:"f"`
}

func (failure ValidationError) Error() string {
	return failure.Parameter + ": " + failure.Message
}

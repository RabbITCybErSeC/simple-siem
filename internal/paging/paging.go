package paging

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// offsetPattern matches the relative-time grammar of the console.
var offsetPattern = regexp.MustCompile(`^now-([1-9]\d*)([mhdw])$`)

var offsetUnits = map[string]time.Duration{
	"m": time.Minute,
	"h": time.Hour,
	"d": 24 * time.Hour,
	"w": 7 * 24 * time.Hour,
}

// ParseTime resolves a contract time expression against now. Accepted forms
// are now, now-<n><m|h|d|w> with a positive count, now/d, now/w, and any RFC
// 3339 time whose UTC offset is zero. Anything else is an error.
func ParseTime(value string, now time.Time) (time.Time, error) {
	now = now.UTC()
	switch value {
	case "now":
		return now, nil
	case "now/d":
		return startOfUTCDay(now), nil
	case "now/w":
		daysSinceMonday := (int(now.Weekday()) + 6) % 7
		return startOfUTCDay(now).AddDate(0, 0, -daysSinceMonday), nil
	}

	if match := offsetPattern.FindStringSubmatch(value); match != nil {
		unit := offsetUnits[match[2]]
		count, err := strconv.ParseInt(match[1], 10, 64)
		// A count whose duration would overflow must be rejected, never
		// wrapped into a time near now.
		if err != nil || count > math.MaxInt64/int64(unit) {
			return time.Time{}, fmt.Errorf("time %q is out of range", value)
		}
		return now.Add(-time.Duration(count) * unit), nil
	}

	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("time %q is not a supported expression", value)
	}
	if _, offset := parsed.Zone(); offset != 0 {
		return time.Time{}, fmt.Errorf("time %q must be UTC (Z or +00:00)", value)
	}
	return parsed.UTC(), nil
}

// startOfUTCDay is midnight of now's UTC day.
func startOfUTCDay(now time.Time) time.Time {
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
}

// invalid builds a ValidationError for a request parameter.
func invalid(parameter, format string, args ...any) ValidationError {
	return ValidationError{Parameter: parameter, Message: fmt.Sprintf(format, args...)}
}

// EncodeCursor builds a keyset cursor of sortValue, id, and filterHash.
func EncodeCursor(sortValue time.Time, id, filterHash string) string {
	encoded, _ := json.Marshal(cursorPayload{
		SortValue: sortValue.UTC().Format(time.RFC3339Nano),
		ID:        id,
		Filter:    filterHash,
	})
	return base64.RawURLEncoding.EncodeToString(encoded)
}

// ParseCursor decodes the shared cursor envelope, checks its filter hash, and
// applies the caller's id rule.
func ParseCursor(cursor, filterHash string, validID func(string) bool) (CursorKey, error) {
	if len(cursor) > MaxCursorBytes {
		return CursorKey{}, ErrInvalidCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return CursorKey{}, ErrInvalidCursor
	}
	var payload cursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return CursorKey{}, ErrInvalidCursor
	}
	sortValue, err := time.Parse(time.RFC3339Nano, payload.SortValue)
	if err != nil || !validID(payload.ID) || payload.Filter != filterHash {
		return CursorKey{}, ErrInvalidCursor
	}
	return CursorKey{SortValue: sortValue.UTC(), ID: payload.ID}, nil
}

// TrimPage returns at most limit rows and the cursor that continues after the
// last kept row. rows holds limit + 1 fetched rows.
func TrimPage[Row any](rows []Row, limit int, filterHash string, key func(Row) (time.Time, string)) ([]Row, *string) {
	if len(rows) <= limit {
		return rows, nil
	}
	rows = rows[:limit]
	sortValue, id := key(rows[limit-1])
	cursor := EncodeCursor(sortValue, id, filterHash)
	return rows, &cursor
}

// HashParts hashes length-prefixed parts, so no two part lists encode alike.
func HashParts(parts ...string) string {
	var builder strings.Builder
	for _, part := range parts {
		builder.WriteString(strconv.Itoa(len(part)))
		builder.WriteByte(':')
		builder.WriteString(part)
	}
	digest := sha256.Sum256([]byte(builder.String()))
	return hex.EncodeToString(digest[:])
}

// EscapeLike makes the three LIKE metacharacters match literally under
// ESCAPE '\'.
func EscapeLike(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `%`, `\%`)
	return strings.ReplaceAll(value, `_`, `\_`)
}

// AllDigits reports whether value is a non-empty run of ASCII digits.
func AllDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

// ValidateValues enforces at most MaxFilterValues items and no repeats.
func ValidateValues(parameter string, values []string) error {
	if len(values) > MaxFilterValues {
		return invalid(parameter, "%s accepts at most %d values", parameter, MaxFilterValues)
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, duplicate := seen[value]; duplicate {
			return invalid(parameter, "%s lists %q twice", parameter, value)
		}
		seen[value] = struct{}{}
	}
	return nil
}

// NormalizeQuery trims q and checks its bounds. An absent q stays empty.
func NormalizeQuery(query string) (string, error) {
	if query == "" {
		return "", nil
	}
	if !utf8.ValidString(query) || strings.ContainsRune(query, 0) {
		return "", invalid("q", "q must be UTF-8 text without NUL characters")
	}
	trimmed := strings.TrimSpace(query)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > MaxQueryRunes {
		return "", invalid("q", "q must be 1 to %d characters after trimming", MaxQueryRunes)
	}
	return trimmed, nil
}

// NormalizeLimit applies the default and bounds of the cursor pages. A nil
// limit is absent and takes the default.
func NormalizeLimit(limit *int) (int, error) {
	if limit == nil {
		return DefaultLimit, nil
	}
	if *limit < 1 || *limit > MaxLimit {
		return 0, invalid("limit", "limit must be 1 to %d", MaxLimit)
	}
	return *limit, nil
}

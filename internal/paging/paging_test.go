package paging

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// testNow is a Wednesday, so now/w crosses back to the Monday before it.
var testNow = time.Date(2026, 11, 11, 13, 45, 0, 0, time.UTC)

func TestParseTime(t *testing.T) {
	monday := time.Date(2026, 11, 9, 8, 30, 0, 0, time.UTC)
	tests := []struct {
		name  string
		value string
		now   time.Time
		want  time.Time
	}{
		{"now", "now", time.Time{}, testNow},
		{"minutes ago", "now-15m", time.Time{}, testNow.Add(-15 * time.Minute)},
		{"hours ago", "now-2h", time.Time{}, testNow.Add(-2 * time.Hour)},
		{"days ago", "now-1d", time.Time{}, testNow.Add(-24 * time.Hour)},
		{"weeks ago", "now-1w", time.Time{}, testNow.Add(-7 * 24 * time.Hour)},
		{"start of day on a Wednesday", "now/d", time.Time{}, time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)},
		{"start of week on a Wednesday", "now/w", time.Time{}, time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)},
		{"start of day on a Monday", "now/d", monday, time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)},
		{"start of week on a Monday", "now/w", monday, time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)},
		{"Z", "2026-11-15T08:30:00Z", time.Time{}, time.Date(2026, 11, 15, 8, 30, 0, 0, time.UTC)},
		{"fractional", "2026-11-15T08:30:00.123Z", time.Time{}, time.Date(2026, 11, 15, 8, 30, 0, 123000000, time.UTC)},
		{"plus zero", "2026-11-15T08:30:00+00:00", time.Time{}, time.Date(2026, 11, 15, 8, 30, 0, 0, time.UTC)},
		{"minus zero", "2026-11-15T08:30:00-00:00", time.Time{}, time.Date(2026, 11, 15, 8, 30, 0, 0, time.UTC)},
		{"non-zero offset", "2026-11-15T08:30:00+02:00", time.Time{}, time.Time{}},
		{"zero count", "now-0m", time.Time{}, time.Time{}},
		{"unsupported unit", "now-5y", time.Time{}, time.Time{}},
		{"garbage", "yesterday", time.Time{}, time.Time{}},
		{"overflowing weeks", "now-99999999999w", time.Time{}, time.Time{}},
		{"overflowing count", "now-99999999999999999999m", time.Time{}, time.Time{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			now := test.now
			if now.IsZero() {
				now = testNow
			}
			got, err := ParseTime(test.value, now)
			if test.want.IsZero() {
				if err == nil {
					t.Fatalf("ParseTime(%q) = %v, want an error", test.value, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTime(%q): %v", test.value, err)
			}
			if !got.Equal(test.want) {
				t.Errorf("ParseTime(%q) = %v, want %v", test.value, got, test.want)
			}
		})
	}
}

func TestCursorRoundTrip(t *testing.T) {
	sortValue := testNow.Add(-90 * time.Minute)
	filterHash := HashParts("status", "OPEN")
	validID := func(id string) bool { return id == "alert-1" }

	key, err := ParseCursor(EncodeCursor(sortValue, "alert-1", filterHash), filterHash, validID)
	if err != nil {
		t.Fatalf("ParseCursor: %v", err)
	}
	if !key.SortValue.Equal(sortValue) {
		t.Errorf("sort value = %v, want %v", key.SortValue, sortValue)
	}
	if key.ID != "alert-1" {
		t.Errorf("id = %q, want alert-1", key.ID)
	}
}

func TestParseCursorRejects(t *testing.T) {
	sortValue := testNow.Add(-time.Hour)
	filterHash := HashParts("status", "OPEN")
	validID := func(id string) bool { return id == "alert-1" }
	validCursor := EncodeCursor(sortValue, "alert-1", filterHash)
	badTime := encodeTestPayload(t, cursorPayload{
		SortValue: "yesterday", ID: "alert-1", Filter: filterHash,
	})
	tests := []struct {
		name       string
		cursor     string
		filterHash string
	}{
		{"other filters", validCursor, HashParts("status", "CLOSED")},
		{"bad base64", "!!!", filterHash},
		{"bad JSON", base64.RawURLEncoding.EncodeToString([]byte("not json")), filterHash},
		{"bad time", badTime, filterHash},
		{"refused id", EncodeCursor(sortValue, "alert-2", filterHash), filterHash},
		{"oversized", strings.Repeat("a", MaxCursorBytes+1), filterHash},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParseCursor(test.cursor, test.filterHash, validID); !errors.Is(err, ErrInvalidCursor) {
				t.Fatalf("ParseCursor error = %v, want ErrInvalidCursor", err)
			}
		})
	}
}

func TestTrimPage(t *testing.T) {
	filterHash := HashParts("list")
	key := func(row pageTestRow) (time.Time, string) { return row.at, row.id }
	rows := []pageTestRow{
		{at: testNow, id: "a"},
		{at: testNow.Add(-time.Minute), id: "b"},
	}

	kept, next := TrimPage(rows, 2, filterHash, key)
	if len(kept) != 2 {
		t.Fatalf("kept %d rows, want 2", len(kept))
	}
	if next != nil {
		t.Errorf("next cursor = %q, want nil when the page is not full", *next)
	}

	rows = append(rows, pageTestRow{at: testNow.Add(-2 * time.Minute), id: "c"})
	kept, next = TrimPage(rows, 2, filterHash, key)
	if len(kept) != 2 {
		t.Fatalf("kept %d rows, want 2", len(kept))
	}
	if next == nil {
		t.Fatal("next cursor = nil, want the last kept row's key")
	}
	decoded, err := ParseCursor(*next, filterHash, func(string) bool { return true })
	if err != nil {
		t.Fatalf("ParseCursor: %v", err)
	}
	if !decoded.SortValue.Equal(rows[1].at) || decoded.ID != rows[1].id {
		t.Errorf("cursor key = %v/%q, want %v/%q", decoded.SortValue, decoded.ID, rows[1].at, rows[1].id)
	}
}

func TestHashPartsKeepsPartBoundaries(t *testing.T) {
	if HashParts("ab", "c") == HashParts("a", "bc") {
		t.Error("different part lists hash alike, want length prefixes to separate them")
	}
	if HashParts() == HashParts("") {
		t.Error("no parts and one empty part hash alike")
	}
}

func TestEscapeLike(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		escaped string
	}{
		{"backslash", `a\b`, `a\\b`},
		{"percent", `100%`, `100\%`},
		{"underscore", `a_b`, `a\_b`},
		{"all three", `\%_`, `\\\%\_`},
		{"plain", `plain`, `plain`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := EscapeLike(test.value); got != test.escaped {
				t.Errorf("EscapeLike(%q) = %q, want %q", test.value, got, test.escaped)
			}
		})
	}
}

func TestAllDigits(t *testing.T) {
	tests := []struct {
		value string
		all   bool
	}{
		{"", false},
		{"0", true},
		{"123", true},
		{"12a", false},
		{"-1", false},
		{" 12", false},
		{"١٢٣", false},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			if got := AllDigits(test.value); got != test.all {
				t.Errorf("AllDigits(%q) = %t, want %t", test.value, got, test.all)
			}
		})
	}
}

func TestValidateValues(t *testing.T) {
	atLimit := make([]string, MaxFilterValues)
	for index := range atLimit {
		atLimit[index] = fmt.Sprintf("value-%d", index)
	}
	if err := ValidateValues("status", atLimit); err != nil {
		t.Fatalf("ValidateValues at the limit: %v", err)
	}
	overLimit := append(atLimit, "value-50")
	expectValidationError(t, ValidateValues("assignee", overLimit), "assignee")
	expectValidationError(t, ValidateValues("detection", []string{"one", "one"}), "detection")
}

func TestNormalizeQuery(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
		ok    bool
	}{
		{"absent", "", "", true},
		{"trimmed", "  ab ", "ab", true},
		{"at the rune limit", strings.Repeat("é", MaxQueryRunes), strings.Repeat("é", MaxQueryRunes), true},
		{"NUL", "a\x00b", "", false},
		{"invalid UTF-8", "\xff", "", false},
		{"only spaces", "   ", "", false},
		{"over the rune limit", strings.Repeat("é", MaxQueryRunes+1), "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := NormalizeQuery(test.query)
			if !test.ok {
				expectValidationError(t, err, "q")
				return
			}
			if err != nil {
				t.Fatalf("NormalizeQuery(%q): %v", test.query, err)
			}
			if got != test.want {
				t.Errorf("NormalizeQuery(%q) = %q, want %q", test.query, got, test.want)
			}
		})
	}
}

func TestNormalizeLimit(t *testing.T) {
	got, err := NormalizeLimit(nil)
	if err != nil || got != DefaultLimit {
		t.Errorf("NormalizeLimit(nil) = %d, %v, want %d", got, err, DefaultLimit)
	}
	got, err = NormalizeLimit(intPointer(MaxLimit))
	if err != nil || got != MaxLimit {
		t.Errorf("NormalizeLimit(%d) = %d, %v, want %d", MaxLimit, got, err, MaxLimit)
	}
	_, err = NormalizeLimit(intPointer(0))
	expectValidationError(t, err, "limit")
	_, err = NormalizeLimit(intPointer(MaxLimit + 1))
	expectValidationError(t, err, "limit")
}

// pageTestRow is the minimal row shape TrimPage pages over.
type pageTestRow struct {
	at time.Time
	id string
}

func encodeTestPayload(t *testing.T, payload any) string {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal cursor payload: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func intPointer(value int) *int {
	return &value
}

func expectValidationError(t *testing.T, err error, parameter string) {
	t.Helper()
	var validation ValidationError
	if !errors.As(err, &validation) || validation.Parameter != parameter {
		t.Fatalf("error = %v, want ValidationError naming %s", err, parameter)
	}
}

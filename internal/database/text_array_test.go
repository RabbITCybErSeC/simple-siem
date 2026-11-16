package database_test

import (
	"reflect"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/database"
)

func TestTextArray(t *testing.T) {
	tests := []struct {
		name      string
		values    []string
		wantSQL   string
		wantBound []any
	}{
		{name: "no values", values: nil, wantSQL: "ARRAY[]::text[]", wantBound: []any{}},
		{name: "one value", values: []string{"a"}, wantSQL: "ARRAY[?]::text[]", wantBound: []any{"a"}},
		{
			name:      "three values",
			values:    []string{"a", "b", "c"},
			wantSQL:   "ARRAY[?,?,?]::text[]",
			wantBound: []any{"a", "b", "c"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sql, bound := database.TextArray(test.values)

			if sql != test.wantSQL {
				t.Fatalf("TextArray() sql = %q, want %q", sql, test.wantSQL)
			}
			if !reflect.DeepEqual(bound, test.wantBound) {
				t.Fatalf("TextArray() bound = %v, want %v", bound, test.wantBound)
			}
		})
	}
}

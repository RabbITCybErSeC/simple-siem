package ocsf

import (
	"testing"
)

func TestEmbeddedSchemaLoadsCleanly(t *testing.T) {
	schema, issues, err := loadSchema()
	if err != nil {
		t.Fatalf("load embedded schema: %v", err)
	}
	if schema == nil {
		t.Fatal("embedded schema is nil")
	}
	if len(issues) != 0 {
		t.Fatalf("embedded schema reported %d initialization issues: %+v", len(issues), issues)
	}
	if got := SchemaVersion(); got != "1.9.0" {
		t.Fatalf("SchemaVersion() = %q, want %q", got, "1.9.0")
	}
}

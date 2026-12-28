package ocsf

import (
	_ "embed"
	"encoding/json"
	"sync"

	"github.com/ocsf/ocsf-toolkit/eventpipeline"
	"github.com/ocsf/ocsf-toolkit/schemaresult"
)

//go:embed schema/ocsf-schema.json
var compiledSchemaJSON []byte

type schemaHeader struct {
	Version string `json:"version"`
}

var embeddedSchema struct {
	once    sync.Once
	schema  *eventpipeline.Schema
	version string
	issues  []schemaresult.InitializationIssue
	err     error
}

// loadSchema decodes and loads the embedded compiled OCSF schema once.
func loadSchema() (*eventpipeline.Schema, []schemaresult.InitializationIssue, error) {
	embeddedSchema.once.Do(func() {
		var header schemaHeader
		if err := json.Unmarshal(compiledSchemaJSON, &header); err != nil {
			embeddedSchema.err = err
			return
		}
		embeddedSchema.version = header.Version
		embeddedSchema.schema, embeddedSchema.issues, embeddedSchema.err = eventpipeline.NewSchemaFromBytes(compiledSchemaJSON)
	})
	return embeddedSchema.schema, embeddedSchema.issues, embeddedSchema.err
}

// SchemaVersion returns the OCSF schema version embedded in this package.
func SchemaVersion() string {
	if _, _, err := loadSchema(); err != nil {
		return ""
	}
	return embeddedSchema.version
}

package converter_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/converter"
)

const validMappingYAML = `
id: test-login
version: 1
description: test mapping
match:
  - field: event.category
    equals: authentication
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  metadata.product.vendor_name: TestVendor
  metadata.product.name: sshd
fields:
  - to: time
    from: "@timestamp"
  - to: metadata.logged_time
    from: event.ingested
  - to: user.name
    from: [user.name, related.user]
  - to: status_id
    from: event.outcome
    values: { success: 1, failure: 2 }
    default: 0
unmapped:
  - key: source_country
    from: source.geo.country_iso_code
`

func TestParseMapping(t *testing.T) {
	mapping := mustParse(t, validMappingYAML)

	if mapping.ID != "test-login" {
		t.Errorf("id = %q, want test-login", mapping.ID)
	}
	if mapping.Version != 1 {
		t.Errorf("version = %d, want 1", mapping.Version)
	}
	if mapping.Description != "test mapping" {
		t.Errorf("description = %q, want test mapping", mapping.Description)
	}
	if len(mapping.Match) != 1 {
		t.Fatalf("match count = %d, want 1", len(mapping.Match))
	}
	condition := mapping.Match[0]
	if condition.Field != "event.category" {
		t.Errorf("match field = %q, want event.category", condition.Field)
	}
	if condition.Equals == nil || *condition.Equals != "authentication" {
		t.Errorf("match equals = %v, want authentication", condition.Equals)
	}
	if condition.In != nil {
		t.Errorf("match in = %v, want nil", condition.In)
	}

	if got := mapping.Constants["class_uid"]; got != "3002" {
		t.Errorf("class_uid constant = %q, want 3002", got)
	}
	if got := mapping.Constants["metadata.product.vendor_name"]; got != "TestVendor" {
		t.Errorf("vendor constant = %q, want TestVendor", got)
	}

	if len(mapping.Fields) != 4 {
		t.Fatalf("field count = %d, want 4", len(mapping.Fields))
	}
	userName := mapping.Fields[2]
	if userName.To != "user.name" {
		t.Errorf("field to = %q, want user.name", userName.To)
	}
	if !reflect.DeepEqual(userName.From, []string{"user.name", "related.user"}) {
		t.Errorf("field from = %v, want [user.name related.user]", userName.From)
	}
	status := mapping.Fields[3]
	if status.Values["success"] != "1" || status.Values["failure"] != "2" {
		t.Errorf("values = %v, want success 1 and failure 2", status.Values)
	}
	if status.Default == nil || *status.Default != "0" {
		t.Errorf("default = %v, want 0", status.Default)
	}

	if len(mapping.Unmapped) != 1 {
		t.Fatalf("unmapped count = %d, want 1", len(mapping.Unmapped))
	}
	if mapping.Unmapped[0].Key != "source_country" {
		t.Errorf("unmapped key = %q, want source_country", mapping.Unmapped[0].Key)
	}
	if !reflect.DeepEqual(mapping.Unmapped[0].From, []string{"source.geo.country_iso_code"}) {
		t.Errorf("unmapped from = %v, want one scalar path", mapping.Unmapped[0].From)
	}
}

func TestParseMappingScalarLiterals(t *testing.T) {
	mapping := mustParse(t, `
id: scalar-test
version: 1
match:
  - field: winlog.event_id
    in: [4624, 4625]
  - field: event.category
    equals: 4625
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  metadata.product.vendor_name: Microsoft
  metadata.product.name: Windows
  metadata.uid: 918273
  message: true
fields:
  - to: time
    from: "@timestamp"
  - to: status_id
    from: event.outcome
    values: { true: 1, 4625: 2 }
    default: 0
`)

	if !reflect.DeepEqual(mapping.Match[0].In, []string{"4624", "4625"}) {
		t.Errorf("in = %v, want [4624 4625]", mapping.Match[0].In)
	}
	if mapping.Match[1].Equals == nil || *mapping.Match[1].Equals != "4625" {
		t.Errorf("equals = %v, want 4625", mapping.Match[1].Equals)
	}
	if mapping.Constants["metadata.uid"] != "918273" {
		t.Errorf("metadata uid = %q, want 918273", mapping.Constants["metadata.uid"])
	}
	if mapping.Constants["message"] != "true" {
		t.Errorf("message = %q, want true", mapping.Constants["message"])
	}
	if mapping.Fields[1].Values["true"] != "1" || mapping.Fields[1].Values["4625"] != "2" {
		t.Errorf("values = %v, want true 1 and 4625 2", mapping.Fields[1].Values)
	}
}

func TestParseMappingAcceptsConstantsOnly(t *testing.T) {
	mustParse(t, `
id: constants-only
version: 1
match:
  - field: event.category
    equals: authentication
constants:
  class_uid: 0
  activity_id: 0
  severity_id: 1
  time: "2026-05-11T10:01:00Z"
  metadata.product.vendor_name: TestVendor
  metadata.product.name: Test
`)
}

func TestParseMappingRejectsInvalidMappings(t *testing.T) {
	const header = `
id: test
version: 1
match: [{field: event.category, equals: authentication}]
`
	const authConstants = `
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
`
	cases := []struct {
		name string
		data string
		want []string
	}{
		{
			"unknown top-level key",
			header + authConstants + `
fields: [{to: time, from: "@timestamp"}]
unexpected: true
`,
			[]string{"unknown field"},
		},
		{
			"legacy additional key is rejected",
			header + authConstants + `
fields: [{to: time, from: "@timestamp"}]
additional: [{key: source_country, from: source.country}]
`,
			[]string{"additional"},
		},
		{
			"duplicate top-level key",
			"id: test\nid: test" + header[len("\nid: test"):] + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"already defined"},
		},
		{
			"version is a string",
			`
id: test
version: "1"
match: [{field: event.category, equals: authentication}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"version", "integer"},
		},
		{
			"id is an integer",
			`
id: 123
version: 1
match: [{field: event.category, equals: authentication}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"id", "string"},
		},
		{
			"match is not a list",
			`
id: test
version: 1
match: authentication
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"match"},
		},
		{
			"from is an integer",
			header + authConstants + `
fields: [{to: time, from: 123}]
`,
			[]string{"from", "string"},
		},
		{
			"invalid id",
			`
id: Test_Mapping
version: 1
match: [{field: event.category, equals: authentication}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{`mapping "Test_Mapping"`, "id"},
		},
		{
			"version below one",
			`
id: test
version: 0
match: [{field: event.category, equals: authentication}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"version", "at least 1"},
		},
		{
			"no match conditions",
			`
id: test
version: 1
match: []
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"match", "at least one"},
		},
		{
			"condition without field",
			`
id: test
version: 1
match: [{equals: authentication}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"match[0].field"},
		},
		{
			"condition with both forms",
			`
id: test
version: 1
match: [{field: event.category, equals: authentication, in: [authentication]}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"match[0]", "exactly one"},
		},
		{
			"condition with neither form",
			`
id: test
version: 1
match: [{field: event.category}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"match[0]", "exactly one"},
		},
		{
			"empty in list",
			`
id: test
version: 1
match: [{field: event.category, in: []}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"match[0]", "exactly one"},
		},
		{
			"in is a scalar",
			`
id: test
version: 1
match: [{field: event.category, in: authentication}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"match[0].in"},
		},
		{
			"missing class_uid constant",
			`
id: test
version: 1
match: [{field: event.category, equals: authentication}]
constants: {activity_id: 1}
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"class_uid", "must be set by a constant"},
		},
		{
			"invalid class_uid constant",
			`
id: test
version: 1
match: [{field: event.category, equals: authentication}]
constants: {class_uid: 9999}
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"constants.class_uid", "9999"},
		},
		{
			"unknown target field",
			header + authConstants + `
fields: [{to: target.user.userid, from: user.name}]
`,
			[]string{"fields[0].to", "target.user.userid", "unknown field"},
		},
		{
			"path belonging to another OCSF class",
			`
id: test
version: 1
match: [{field: event.category, equals: authentication}]
constants: {class_uid: 0}
fields:
  - {to: time, from: "@timestamp"}
  - {to: user.name, from: user.name}
`,
			[]string{"fields[1].to", "user.name", "unknown field"},
		},
		{
			"unknown constant path",
			header + `
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  target.process.pid: "1"
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"target.process.pid", "unknown field"},
		},
		{
			"path set twice across a constant and a field",
			header + `
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  time: "2026-05-11T10:01:00Z"
fields:
  - {to: time, from: "@timestamp"}
`,
			[]string{"time", "set more than once"},
		},
		{
			"path set twice by two fields",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp"}
  - {to: time, from: event.created}
`,
			[]string{"time", "set more than once"},
		},
		{
			"field without from",
			header + authConstants + `
fields: [{to: time}]
`,
			[]string{"fields[0].from", "at least one"},
		},
		{
			"field with empty from",
			header + authConstants + `
fields: [{to: time, from: ""}]
`,
			[]string{"fields[0].from"},
		},
		{
			"unknown transform",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp", transforms: [uppercase]}
`,
			[]string{"fields[0].transforms", "uppercase"},
		},
		{
			"invalid constant value",
			header + `
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  status_id: LOGIN
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"constants.status_id", "LOGIN"},
		},
		{
			"invalid values target",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp"}
  - {to: status_id, from: event.outcome, values: {success: ALLOWED}}
`,
			[]string{"fields[1].values", "ALLOWED"},
		},
		{
			"invalid default",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp"}
  - {to: status_id, from: event.outcome, default: NOPE}
`,
			[]string{"fields[1].default", "NOPE"},
		},
		{
			"invalid unmapped key",
			header + authConstants + `
fields: [{to: time, from: "@timestamp"}]
unmapped: [{key: Bad-Key, from: source.country}]
`,
			[]string{"unmapped[0].key", "Bad-Key"},
		},
		{
			"duplicate unmapped key",
			header + authConstants + `
fields: [{to: time, from: "@timestamp"}]
unmapped:
  - {key: source_country, from: source.country}
  - {key: source_country, from: destination.country}
`,
			[]string{"unmapped[1].key", "set more than once"},
		},
		{
			"field and unmapped set the same path",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp"}
  - {to: unmapped.source_country, from: source.country}
unmapped:
  - {key: source_country, from: source.country}
`,
			[]string{"unmapped[0].key", "set more than once"},
		},
		{
			"constant and unmapped set the same path",
			header + `
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  unmapped.source_country: US
fields: [{to: time, from: "@timestamp"}]
unmapped:
  - {key: source_country, from: source.country}
`,
			[]string{"unmapped[0].key", "set more than once"},
		},
		{
			"unmapped without from",
			header + authConstants + `
fields: [{to: time, from: "@timestamp"}]
unmapped: [{key: source_country}]
`,
			[]string{"unmapped[0].from", "at least one"},
		},
		{
			"missing time",
			header + authConstants,
			[]string{"time", "must be set"},
		},
		{
			"unknown nested field",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp", unexpected: true}
`,
			[]string{"unknown field"},
		},
		{
			"duplicate nested key",
			header + authConstants + `
fields:
  - to: time
    to: time
    from: "@timestamp"
`,
			[]string{"already defined"},
		},
		{
			"non-scalar values target",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp"}
  - {to: status_id, from: event.outcome, values: {success: 1.5}}
`,
			[]string{"string, integer, or boolean"},
		},
		{
			"float values key",
			header + authConstants + `
fields:
  - {to: time, from: "@timestamp"}
  - {to: status_id, from: event.outcome, values: {1.5: 1}}
`,
			[]string{"values", "string, integer, or boolean"},
		},
		{
			"float constant value",
			header + `
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  message: 1.5
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"constants.message", "string, integer, or boolean"},
		},
		{
			"non-string description",
			`
id: test
version: 1
description: 42
match: [{field: event.category, equals: authentication}]
` + authConstants + `
fields: [{to: time, from: "@timestamp"}]
`,
			[]string{"description", "string"},
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			_, err := converter.ParseMapping([]byte(test.data))
			if err == nil {
				t.Fatal("ParseMapping returned nil error")
			}
			for _, want := range test.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestLoadMappingsKeepsOrder(t *testing.T) {
	dir := t.TempDir()
	first := writeMappingFile(t, dir, "first.yaml", minimalMapping("first-mapping"))
	second := writeMappingFile(t, dir, "second.yaml", minimalMapping("second-mapping"))

	mappings, err := converter.LoadMappings([]string{second, first})
	if err != nil {
		t.Fatalf("LoadMappings: %v", err)
	}
	if len(mappings) != 2 {
		t.Fatalf("mapping count = %d, want 2", len(mappings))
	}
	if mappings[0].ID != "second-mapping" || mappings[1].ID != "first-mapping" {
		t.Errorf("ids = [%s %s], want [second-mapping first-mapping]", mappings[0].ID, mappings[1].ID)
	}
}

func TestLoadMappingsRejectsDuplicateIDs(t *testing.T) {
	dir := t.TempDir()
	first := writeMappingFile(t, dir, "first.yaml", minimalMapping("same-id"))
	second := writeMappingFile(t, dir, "second.yaml", minimalMapping("same-id"))

	_, err := converter.LoadMappings([]string{first, second})
	if err == nil {
		t.Fatal("LoadMappings returned nil error for duplicate ids")
	}
	for _, path := range []string{first, second} {
		if !strings.Contains(err.Error(), path) {
			t.Errorf("error = %q, want it to name %s", err, path)
		}
	}
}

func TestLoadMappingsRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	path := writeMappingFile(t, dir, "big.yaml", strings.Repeat("# filler\n", (1<<20)/9+10))

	_, err := converter.LoadMappings([]string{path})
	if err == nil {
		t.Fatal("LoadMappings returned nil error for an oversized file")
	}
	if !strings.Contains(err.Error(), "1048576") {
		t.Errorf("error = %q, want it to mention the 1 MiB limit", err)
	}
}

func TestLoadMappingsWrapsFileError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, err := converter.LoadMappings([]string{path})
	if err == nil {
		t.Fatal("LoadMappings returned nil error for a missing file")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error = %q, want it to name %s", err, path)
	}
}

func mustParse(t *testing.T, data string) converter.Mapping {
	t.Helper()
	mapping, err := converter.ParseMapping([]byte(data))
	if err != nil {
		t.Fatalf("ParseMapping: %v", err)
	}
	return mapping
}

func minimalMapping(id string) string {
	return fmt.Sprintf(`
id: %s
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  metadata.product.vendor_name: TestVendor
  metadata.product.name: sshd
fields: [{to: time, from: "@timestamp"}]
`, id)
}

func writeMappingFile(t *testing.T, dir string, name string, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

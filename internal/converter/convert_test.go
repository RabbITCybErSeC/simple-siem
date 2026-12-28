package converter_test

import (
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/converter"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
)

var testNow = time.Date(2026, time.May, 11, 12, 0, 0, 0, time.UTC)

const testRetention = 72 * time.Hour

const convertLoginMapping = `
id: test-login
version: 3
match:
  - field: event.category
    equals: authentication
  - field: process.name
    equals: sshd
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  metadata.product.vendor_name: TestVendor
  metadata.product.name: sshd
  service.name: sshd
fields:
  - to: time
    from: "@timestamp"
  - to: metadata.logged_time
    from: event.ingested
  - to: metadata.event_code
    from: event.action
  - to: user.name
    from: [user.name, related.user]
  - to: dst_endpoint.hostname
    from: host.name
  - to: src_endpoint.ip
    from: source.ip
  - to: src_endpoint.port
    from: source.port
  - to: status_id
    from: event.outcome
    values: { success: 1, failure: 2 }
    default: 0
`

func TestConvertValidLogin(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "2026-05-11T10:01:00.000Z",
		"event": {
			"category": ["authentication"],
			"action": "ssh_login",
			"outcome": "failure",
			"ingested": "2026-05-11T10:01:04.000Z"
		},
		"process": {"name": "sshd"},
		"user": {"name": "Alice"},
		"host": {"name": "WEB01"},
		"source": {"ip": "::ffff:203.0.113.7", "port": 52114}
	}`)

	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	if result.MappingID != "test-login" || result.MappingVersion != 3 {
		t.Errorf("mapping = %q v%d, want test-login v3", result.MappingID, result.MappingVersion)
	}
	if len(result.Errors) != 0 {
		t.Errorf("errors = %v, want none", result.Errors)
	}

	event := result.Event
	if event.ClassUID() != ocsf.ClassAuthentication {
		t.Fatalf("ClassUID = %d, want Authentication", event.ClassUID())
	}
	if event.TypeUID() != ocsf.TypeAuthenticationLogon {
		t.Fatalf("TypeUID = %d, want 300201", event.TypeUID())
	}
	if want := time.Date(2026, time.May, 11, 10, 1, 0, 0, time.UTC); !event.EventTime().Equal(want) {
		t.Errorf("event timestamp = %v, want %v", event.EventTime(), want)
	}
	auth, ok := event.AsAuthentication()
	if !ok {
		t.Fatal("Event is not Authentication")
	}
	if want := time.Date(2026, time.May, 11, 10, 1, 4, 0, time.UTC).UnixMilli(); auth.Metadata.LoggedTime != want {
		t.Errorf("logged time = %d, want %d", auth.Metadata.LoggedTime, want)
	}
	if auth.Metadata.Version != ocsf.SchemaVersion() {
		t.Errorf("metadata version = %q, want %q", auth.Metadata.Version, ocsf.SchemaVersion())
	}
	if auth.Metadata.Product.VendorName != "TestVendor" || auth.Metadata.Product.Name != "sshd" {
		t.Errorf("product = %#v, want TestVendor/sshd", auth.Metadata.Product)
	}
	if auth.Metadata.EventCode != "ssh_login" {
		t.Errorf("event code = %q, want ssh_login", auth.Metadata.EventCode)
	}
	if auth.CategoryUID != ocsf.CategoryIAM {
		t.Errorf("category = %d, want IAM", auth.CategoryUID)
	}
	if auth.SeverityID != ocsf.SeverityInformational || auth.Severity != "Informational" {
		t.Errorf("severity = (%d, %q), want Informational", auth.SeverityID, auth.Severity)
	}
	if auth.ActivityName != "Logon" || auth.ClassName != "Authentication" {
		t.Errorf("enriched activity/class = (%q, %q)", auth.ActivityName, auth.ClassName)
	}
	if auth.StatusID != ocsf.StatusFailure || auth.Status != "Failure" {
		t.Errorf("status = (%d, %q), want Failure", auth.StatusID, auth.Status)
	}
	if auth.User.Name != "alice" {
		t.Errorf("user name = %q, want alice", auth.User.Name)
	}
	if auth.DstEndpoint.Hostname != "web01" {
		t.Errorf("dst hostname = %q, want web01", auth.DstEndpoint.Hostname)
	}
	if auth.SrcEndpoint.IP != "203.0.113.7" {
		t.Errorf("src ip = %q, want 203.0.113.7", auth.SrcEndpoint.IP)
	}
	if auth.SrcEndpoint.Port != 52114 {
		t.Errorf("src port = %d, want 52114", auth.SrcEndpoint.Port)
	}
	if auth.Service.Name != "sshd" {
		t.Errorf("service = %q, want sshd", auth.Service.Name)
	}
	if len(auth.Observables) == 0 {
		t.Error("enriched event has no observables")
	}
}

func TestConvertFirstNonEmptySource(t *testing.T) {
	mapping := mustParse(t, convertLoginMapping)

	result := convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": ""},
		"related": {"user": ["bob"]},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ := result.Event.AsAuthentication()
	if auth.User.Name != "bob" {
		t.Errorf("user name = %q, want bob", auth.User.Name)
	}

	result = convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": "alice"},
		"related": {"user": ["bob"]},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ = result.Event.AsAuthentication()
	if auth.User.Name != "alice" {
		t.Errorf("user name = %q, want the first non-empty source alice", auth.User.Name)
	}
}

func TestConvertFirstNonEmptyAfterTransforms(t *testing.T) {
	mapping := mustParse(t, `
id: fallback-test
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  status_id: 2
  metadata.product.vendor_name: TestVendor
  metadata.product.name: sshd
fields:
  - {to: time, from: "@timestamp"}
  - {to: src_endpoint.ip, from: [winlog.event_data.IpAddress, source.ip], transforms: [dash_as_empty]}
  - {to: user.name, from: [user.name, related.user]}
  - {to: dst_endpoint.hostname, from: host.name}
`)
	result := convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication"},
		"winlog": {"event_data": {"IpAddress": "-"}},
		"source": {"ip": "203.0.113.7"},
		"user": {"name": "  "},
		"related": {"user": ["bob"]},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ := result.Event.AsAuthentication()
	if auth.SrcEndpoint.IP != "203.0.113.7" {
		t.Errorf("src ip = %q, want source.ip after the dash source became empty", auth.SrcEndpoint.IP)
	}
	if auth.User.Name != "bob" {
		t.Errorf("user name = %q, want bob after the whitespace source became empty", auth.User.Name)
	}
}

func TestConvertResolutionErrorFallsThrough(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": {"first": "alice"}},
		"related": {"user": ["bob"]},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ := result.Event.AsAuthentication()
	if auth.User.Name != "bob" {
		t.Errorf("user name = %q, want the next source bob", auth.User.Name)
	}
	if len(result.Errors) != 0 {
		t.Errorf("errors = %v, want none when a later source resolves", result.Errors)
	}
}

func TestConvertDropsDuplicateValidationError(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "not-a-date",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": "alice"},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeQuarantined {
		t.Fatalf("outcome = %q, want QUARANTINED", result.Outcome)
	}
	var timestampErrors []ocsf.ValidationError
	for _, problem := range result.Errors {
		if problem.Path == "time" {
			timestampErrors = append(timestampErrors, problem)
		}
	}
	if len(timestampErrors) != 1 {
		t.Fatalf("time errors = %v, want exactly one", timestampErrors)
	}
	if !strings.Contains(timestampErrors[0].Message, "RFC 3339") {
		t.Errorf("message = %q, want the Set error to be kept", timestampErrors[0].Message)
	}
}

func TestConvertValuesAndDefault(t *testing.T) {
	mapping := mustParse(t, `
id: values-test
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  status_id: 2
  user.name: alice
  dst_endpoint.hostname: web01
  metadata.product.name: sshd
fields:
  - {to: time, from: "@timestamp"}
  - {to: metadata.product.vendor_name, from: event.vendor, values: {known: KnownVendor}, default: UnknownVendor}
  - {to: status_detail, from: event.outcome, values: {success: ok}}
`)

	result := convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "vendor": "other", "outcome": "other"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ := result.Event.AsAuthentication()
	if auth.Metadata.Product.VendorName != "UnknownVendor" {
		t.Errorf("vendor = %q, want the default UnknownVendor", auth.Metadata.Product.VendorName)
	}
	if auth.StatusDetail != "" {
		t.Errorf("status detail = %q, want unset when no values entry and no default", auth.StatusDetail)
	}

	result = convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "vendor": "known", "outcome": "success"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ = result.Event.AsAuthentication()
	if auth.Metadata.Product.VendorName != "KnownVendor" {
		t.Errorf("vendor = %q, want KnownVendor", auth.Metadata.Product.VendorName)
	}
	if auth.StatusDetail != "ok" {
		t.Errorf("status detail = %q, want ok", auth.StatusDetail)
	}
}

func TestConvertRepeatedAndScalarTargets(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": "alice"},
		"host": {"name": ["web01", "web02"]},
		"source": {"ip": ["not-an-ip", "203.0.113.7", "2001:db8::1"], "port": 52114}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ := result.Event.AsAuthentication()
	if auth.SrcEndpoint.IP != "203.0.113.7" {
		t.Errorf("src ip = %q, want the first valid canonical IP", auth.SrcEndpoint.IP)
	}
	if auth.DstEndpoint.Hostname != "web01" {
		t.Errorf("dst hostname = %q, want the first element web01", auth.DstEndpoint.Hostname)
	}
}

func TestConvertTransforms(t *testing.T) {
	mapping := mustParse(t, `
id: transforms-test
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
  status_id: 2
  metadata.product.vendor_name: TestVendor
  metadata.product.name: sshd
fields:
  - {to: time, from: "@timestamp"}
  - {to: user.name, from: user.name, transforms: [trim, lowercase, strip_domain]}
  - {to: dst_endpoint.hostname, from: host.name}
`)
	result := convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication"},
		"user": {"name": "  CORP\\Alice  "},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ := result.Event.AsAuthentication()
	if auth.User.Name != "alice" {
		t.Errorf("user name = %q, want alice after trim, lowercase, strip_domain", auth.User.Name)
	}
}

func TestConvertUnmappedFields(t *testing.T) {
	mapping := mustParse(t, `
id: unmapped-test
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 0
  activity_id: 0
  severity_id: 1
  metadata.product.vendor_name: TestVendor
  metadata.product.name: Test
fields: [{to: time, from: "@timestamp"}]
unmapped:
  - {key: source_country, from: source.geo.country_iso_code, transforms: [trim, lowercase]}
  - {key: workstation, from: winlog.event_data.WorkstationName, transforms: [dash_as_empty]}
`)
	result := convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication"},
		"source": {"geo": {"country_iso_code": " US "}},
		"winlog": {"event_data": {"WorkstationName": "-"}}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	base, ok := result.Event.AsBaseEvent()
	if !ok {
		t.Fatal("Event is not BaseEvent")
	}
	if got := base.Unmapped["source_country"]; got != "us" {
		t.Errorf("source_country = %q, want us", got)
	}
	if _, ok := base.Unmapped["workstation"]; ok {
		t.Errorf("workstation = %q, want the empty transformed value to be skipped", base.Unmapped["workstation"])
	}
}

func TestConvertPayloadNotAnObject(t *testing.T) {
	cases := []string{
		`[1, 2]`,
		`{"a":`,
		`"text"`,
		`null`,
		``,
		`{"a": 1} {"b": 2}`,
	}
	mapping := mustParse(t, convertLoginMapping)
	for _, payload := range cases {
		result := convertPayload(t, mapping, payload)
		if result.Outcome != converter.OutcomeQuarantined {
			t.Errorf("payload %q outcome = %q, want QUARANTINED", payload, result.Outcome)
		}
		if result.MappingID != "" {
			t.Errorf("payload %q mapping id = %q, want empty", payload, result.MappingID)
		}
		if len(result.Errors) != 1 || result.Errors[0].Path != "payload" {
			t.Errorf("payload %q errors = %v, want one error for payload", payload, result.Errors)
		}
	}
}

func TestConvertUnmapped(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "process", "outcome": "success"},
		"process": {"name": "bash"}
	}`)
	if result.Outcome != converter.OutcomeUnmapped {
		t.Errorf("outcome = %q, want UNMAPPED; errors = %v", result.Outcome, result.Errors)
	}
	if result.MappingID != "" || result.MappingVersion != 0 {
		t.Errorf("mapping = %q v%d, want empty", result.MappingID, result.MappingVersion)
	}
	if len(result.Errors) != 0 {
		t.Errorf("errors = %v, want none", result.Errors)
	}
}

func TestConvertValidationFailure(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeQuarantined {
		t.Fatalf("outcome = %q, want QUARANTINED", result.Outcome)
	}
	if result.MappingID != "test-login" || result.MappingVersion != 3 {
		t.Errorf("mapping = %q v%d, want test-login v3", result.MappingID, result.MappingVersion)
	}
	if !hasValidationError(result.Errors, "user.name") {
		t.Errorf("errors = %v, want an error for user.name", result.Errors)
	}
}

func TestConvertFieldResolutionError(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": {"first": "alice"}},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeQuarantined {
		t.Fatalf("outcome = %q, want QUARANTINED", result.Outcome)
	}
	found := false
	for _, problem := range result.Errors {
		if problem.Path == "user.name" && strings.Contains(problem.Message, "from user.name: expected a scalar") {
			found = true
		}
	}
	if !found {
		t.Errorf("errors = %v, want a resolution error for user.name", result.Errors)
	}
}

func TestConvertFieldSetError(t *testing.T) {
	result := convertPayload(t, mustParse(t, convertLoginMapping), `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": "alice"},
		"host": {"name": "web01"},
		"source": {"ip": "not-an-ip", "port": 52114}
	}`)
	if result.Outcome != converter.OutcomeQuarantined {
		t.Fatalf("outcome = %q, want QUARANTINED", result.Outcome)
	}
	found := false
	for _, problem := range result.Errors {
		if problem.Path == "src_endpoint.ip" && strings.Contains(problem.Message, "must be an IP address") {
			found = true
		}
	}
	if !found {
		t.Errorf("errors = %v, want a Set error for src_endpoint.ip", result.Errors)
	}
}

func TestConvertFutureEventTime(t *testing.T) {
	payload := `{
		"@timestamp": "` + testNow.Add(25*time.Hour).Format(time.RFC3339) + `",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": "alice"},
		"host": {"name": "web01"}
	}`
	result := convertPayload(t, mustParse(t, convertLoginMapping), payload)
	if result.Outcome != converter.OutcomeQuarantined {
		t.Fatalf("outcome = %q, want QUARANTINED", result.Outcome)
	}
	if !hasValidationError(result.Errors, "time") {
		t.Errorf("errors = %v, want an error for time", result.Errors)
	}
}

func TestConvertLateBeyondRetention(t *testing.T) {
	payload := `{
		"@timestamp": "` + testNow.Add(-73*time.Hour).Format(time.RFC3339) + `",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"user": {"name": "alice"},
		"host": {"name": "web01"}
	}`
	result := convertPayload(t, mustParse(t, convertLoginMapping), payload)
	if result.Outcome != converter.OutcomeLateBeyondRetention {
		t.Fatalf("outcome = %q, want LATE_BEYOND_RETENTION; errors = %v", result.Outcome, result.Errors)
	}
	if result.MappingID != "test-login" || result.MappingVersion != 3 {
		t.Errorf("mapping = %q v%d, want test-login v3", result.MappingID, result.MappingVersion)
	}
	if len(result.Errors) != 0 {
		t.Errorf("errors = %v, want none", result.Errors)
	}
}

func TestConvertTimeBoundaries(t *testing.T) {
	for _, timestamp := range []time.Time{testNow.Add(24 * time.Hour), testNow.Add(-72 * time.Hour)} {
		payload := `{
			"@timestamp": "` + timestamp.Format(time.RFC3339) + `",
			"event": {"category": "authentication", "outcome": "failure"},
			"process": {"name": "sshd"},
			"user": {"name": "alice"},
			"host": {"name": "web01"}
		}`
		result := convertPayload(t, mustParse(t, convertLoginMapping), payload)
		if result.Outcome != converter.OutcomeConverted {
			t.Errorf("event time %v outcome = %q, want CONVERTED; errors = %v", timestamp, result.Outcome, result.Errors)
		}
	}
}

func TestConvertLateButInvalidIsQuarantined(t *testing.T) {
	payload := `{
		"@timestamp": "` + testNow.Add(-73*time.Hour).Format(time.RFC3339) + `",
		"event": {"category": "authentication", "outcome": "failure"},
		"process": {"name": "sshd"},
		"host": {"name": "web01"}
	}`
	result := convertPayload(t, mustParse(t, convertLoginMapping), payload)
	if result.Outcome != converter.OutcomeQuarantined {
		t.Errorf("outcome = %q, want QUARANTINED because validation errors win", result.Outcome)
	}
}

func TestConvertCollectsAndSortsErrors(t *testing.T) {
	mapping := mustParse(t, `
id: errors-test
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 3002
  activity_id: 1
  severity_id: 1
fields:
  - {to: time, from: "@timestamp"}
  - {to: user.name, from: user}
  - {to: dst_endpoint.hostname, from: host}
  - {to: status_id, from: event.outcome}
`)
	result := convertPayload(t, mapping, `{
		"@timestamp": "not-a-time",
		"event": {"category": "authentication", "outcome": "allow"},
		"user": {"name": "alice"},
		"host": {"name": "web01"}
	}`)
	if result.Outcome != converter.OutcomeQuarantined {
		t.Fatalf("outcome = %q, want QUARANTINED", result.Outcome)
	}
	if len(result.Errors) < 4 {
		t.Fatalf("errors = %v, want several collected errors", result.Errors)
	}
	for index := 1; index < len(result.Errors); index++ {
		if result.Errors[index-1].Path > result.Errors[index].Path {
			t.Errorf("errors are not sorted by path: %v", result.Errors)
			break
		}
	}
	for _, path := range []string{"time", "user.name", "dst_endpoint.hostname", "status_id"} {
		if !hasValidationError(result.Errors, path) {
			t.Errorf("errors = %v, want %s", result.Errors, path)
		}
	}
}

func TestConvertFirstMatchingMappingWins(t *testing.T) {
	first := mustParse(t, `
id: first
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 0
  activity_id: 0
  severity_id: 1
  metadata.product.vendor_name: First
  metadata.product.name: Test
fields: [{to: time, from: "@timestamp"}]
`)
	second := mustParse(t, `
id: second
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 0
  activity_id: 0
  severity_id: 1
  metadata.product.vendor_name: Second
  metadata.product.name: Test
fields: [{to: time, from: "@timestamp"}]
`)
	converterInstance, err := converter.New([]converter.Mapping{first, second}, testRetention)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	result := converterInstance.Convert([]byte(`{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication"}
	}`), testNow)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	if result.MappingID != "first" {
		t.Errorf("mapping id = %q, want first", result.MappingID)
	}
	base, ok := result.Event.AsBaseEvent()
	if !ok {
		t.Fatal("Event is not BaseEvent")
	}
	if base.Metadata.Product.VendorName != "First" {
		t.Errorf("vendor = %q, want First", base.Metadata.Product.VendorName)
	}
}

func TestConvertExplicitTypeUIDAndSeverity(t *testing.T) {
	mapping := mustParse(t, `
id: explicit-test
version: 1
match: [{field: event.category, equals: authentication}]
constants:
  class_uid: 3002
  activity_id: 2
  severity_id: 4
  type_uid: 300202
  metadata.product.vendor_name: TestVendor
  metadata.product.name: sshd
  user.name: alice
  dst_endpoint.hostname: web01
fields: [{to: time, from: "@timestamp"}]
`)
	result := convertPayload(t, mapping, `{
		"@timestamp": "2026-05-11T10:01:00Z",
		"event": {"category": "authentication"}
	}`)
	if result.Outcome != converter.OutcomeConverted {
		t.Fatalf("outcome = %q, want CONVERTED; errors = %v", result.Outcome, result.Errors)
	}
	auth, _ := result.Event.AsAuthentication()
	if auth.TypeUID != ocsf.TypeAuthenticationLogoff {
		t.Errorf("type_uid = %d, want 300202", auth.TypeUID)
	}
	if auth.SeverityID != ocsf.SeverityHigh {
		t.Errorf("severity_id = %d, want High", auth.SeverityID)
	}
}

func convertPayload(t *testing.T, mapping converter.Mapping, payload string) converter.Result {
	t.Helper()
	converterInstance, err := converter.New([]converter.Mapping{mapping}, testRetention)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return converterInstance.Convert([]byte(payload), testNow)
}

func TestNewRejectsInvalidArguments(t *testing.T) {
	mapping := mustParse(t, convertLoginMapping)

	if _, err := converter.New(nil, testRetention); err == nil {
		t.Error("New(nil, 72h) = nil error, want an error")
	} else if !strings.Contains(err.Error(), "mapping") {
		t.Errorf("error = %q, want it to mention mappings", err)
	}

	for _, retention := range []time.Duration{0, -time.Hour} {
		if _, err := converter.New([]converter.Mapping{mapping}, retention); err == nil {
			t.Errorf("New(mapping, %v) = nil error, want an error", retention)
		} else if !strings.Contains(err.Error(), "retention") {
			t.Errorf("error = %q, want it to mention retention", err)
		}
	}
}

func hasValidationError(errors []ocsf.ValidationError, path string) bool {
	for _, problem := range errors {
		if problem.Path == path {
			return true
		}
	}
	return false
}

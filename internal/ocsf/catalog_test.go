package ocsf

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLookupAuthenticationUserName(t *testing.T) {
	field, ok := Lookup(ClassAuthentication, "user.name")
	if !ok {
		t.Fatal("Lookup(ClassAuthentication, user.name) not found")
	}
	if field.Kind != KindUserID {
		t.Fatalf("Kind = %q, want %q", field.Kind, KindUserID)
	}
	auth := &Authentication{}
	if err := field.Set(auth, " Alice "); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if auth.User.Name != "alice" {
		t.Fatalf("auth.User.Name = %q, want alice", auth.User.Name)
	}
	value, found := field.Get(auth)
	if !found || value != "alice" {
		t.Fatalf("Get = (%q, %v), want (alice, true)", value, found)
	}
}

func TestLookupRejectsUnknownPathsAndClasses(t *testing.T) {
	for _, test := range []struct {
		class ClassUID
		path  string
	}{
		{ClassAuthentication, "target.user.userid"},
		{ClassAuthentication, "metadata.ingested_timestamp"},
		{ClassBaseEvent, "user.name"},
		{ClassBaseEvent, "src_endpoint.ip"},
		{ClassUID(9999), "time"},
		{ClassAuthentication, "additional.foo"},
		{ClassAuthentication, "unmapped.Bad-Key"},
		{ClassAuthentication, "unmapped."},
	} {
		if field, ok := Lookup(test.class, test.path); ok {
			t.Errorf("Lookup(%d, %q) = %+v, want not found", test.class, test.path, field.Path)
		}
	}
}

func TestCatalogNormalizesValues(t *testing.T) {
	auth := &Authentication{}
	cases := []struct {
		path string
		raw  string
		want string
		get  func(*Authentication) string
	}{
		{"actor.user.name", "  Bob ", "bob", func(a *Authentication) string { return a.Actor.User.Name }},
		{"dst_endpoint.hostname", " Web01.Example. ", "web01.example", func(a *Authentication) string { return a.DstEndpoint.Hostname }},
		{"src_endpoint.ip", " 2001:0DB8::1 ", "2001:db8::1", func(a *Authentication) string { return a.SrcEndpoint.IP }},
		{"user.uid", " S-1-5-21 ", "S-1-5-21", func(a *Authentication) string { return a.User.UID }},
	}
	for _, test := range cases {
		field, ok := Lookup(ClassAuthentication, test.path)
		if !ok {
			t.Fatalf("Lookup(%q) not found", test.path)
		}
		if err := field.Set(auth, test.raw); err != nil {
			t.Fatalf("Set(%q, %q): %v", test.path, test.raw, err)
		}
		if got := test.get(auth); got != test.want {
			t.Errorf("%s = %q, want %q", test.path, got, test.want)
		}
		value, found := field.Get(auth)
		if !found || value != test.want {
			t.Errorf("Get(%q) = (%q, %v), want (%q, true)", test.path, value, found, test.want)
		}
	}

	ipField, _ := Lookup(ClassAuthentication, "src_endpoint.ip")
	if err := ipField.Set(auth, "not-an-ip"); err == nil {
		t.Fatal("Set invalid IP succeeded")
	}
	if err := ipField.Set(auth, "fe80::1%eth0"); err == nil {
		t.Fatal("Set zoned IPv6 succeeded")
	}
	if err := ipField.Set(auth, "198.51.100.4"); err != nil {
		t.Fatalf("Set IPv4: %v", err)
	}
	if auth.SrcEndpoint.IP != "198.51.100.4" {
		t.Fatalf("SrcEndpoint.IP = %q, want replacement single IP", auth.SrcEndpoint.IP)
	}
}

func TestCatalogPortsAndTimestamps(t *testing.T) {
	auth := &Authentication{}
	portField, ok := Lookup(ClassAuthentication, "src_endpoint.port")
	if !ok {
		t.Fatal("src_endpoint.port not found")
	}
	if err := portField.Set(auth, "0"); err != nil {
		t.Fatalf("Set port 0: %v", err)
	}
	if auth.SrcEndpoint.Port != 0 {
		t.Fatalf("Port = %d, want 0", auth.SrcEndpoint.Port)
	}
	if err := portField.Set(auth, " 65535 "); err != nil {
		t.Fatalf("Set port 65535: %v", err)
	}
	if value, found := portField.Get(auth); !found || value != "65535" {
		t.Fatalf("Get port = (%q, %v), want (65535, true)", value, found)
	}
	if err := portField.Set(auth, "65536"); err == nil {
		t.Fatal("Set port 65536 succeeded")
	}
	if err := portField.Set(auth, "-1"); err == nil {
		t.Fatal("Set port -1 succeeded")
	}

	timeField, ok := Lookup(ClassAuthentication, "time")
	if !ok {
		t.Fatal("time not found")
	}
	timestamp := time.Date(2026, time.May, 11, 10, 1, 0, 123000000, time.UTC)
	if err := timeField.Set(auth, timestamp.Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("Set time RFC3339: %v", err)
	}
	if auth.Time != timestamp.UnixMilli() {
		t.Fatalf("Time = %d, want %d", auth.Time, timestamp.UnixMilli())
	}
	if value, found := timeField.Get(auth); !found || value != "1778493660123" {
		t.Fatalf("Get time = (%q, %v), want epoch milliseconds", value, found)
	}
	if err := timeField.Set(auth, "1778493660123"); err != nil {
		t.Fatalf("Set time epoch ms: %v", err)
	}
	if auth.Time != 1778493660123 {
		t.Fatalf("Time = %d, want 1778493660123", auth.Time)
	}
	if err := timeField.Set(auth, "not-a-time"); err == nil {
		t.Fatal("Set invalid time succeeded")
	}

	loggedField, ok := Lookup(ClassAuthentication, "metadata.logged_time")
	if !ok {
		t.Fatal("metadata.logged_time not found")
	}
	if err := loggedField.Set(auth, "2026-05-11T10:01:03Z"); err != nil {
		t.Fatalf("Set logged_time: %v", err)
	}
	if auth.Metadata.LoggedTime != time.Date(2026, time.May, 11, 10, 1, 3, 0, time.UTC).UnixMilli() {
		t.Fatalf("LoggedTime = %d", auth.Metadata.LoggedTime)
	}
}

func TestCatalogEnums(t *testing.T) {
	auth := &Authentication{}
	statusField, ok := Lookup(ClassAuthentication, "status_id")
	if !ok {
		t.Fatal("status_id not found")
	}
	for _, want := range []string{"0", "1", "2", "99"} {
		if !slices.Contains(statusField.Values, want) {
			t.Errorf("status_id Values missing %q: %v", want, statusField.Values)
		}
	}
	if err := statusField.Set(auth, "2"); err != nil {
		t.Fatalf("Set status_id: %v", err)
	}
	if auth.StatusID != StatusFailure {
		t.Fatalf("StatusID = %v, want Failure", auth.StatusID)
	}
	if value, found := statusField.Get(auth); !found || value != "2" {
		t.Fatalf("Get status_id = (%q, %v), want (2, true)", value, found)
	}
	if err := statusField.Set(auth, "7"); err == nil {
		t.Fatal("Set invalid status_id succeeded")
	}

	classField, ok := Lookup(ClassAuthentication, "class_uid")
	if !ok {
		t.Fatal("class_uid not found")
	}
	if err := classField.Set(auth, "3002"); err != nil {
		t.Fatalf("Set class_uid: %v", err)
	}
	if value, found := classField.Get(auth); !found || value != "3002" {
		t.Fatalf("Get class_uid = (%q, %v), want (3002, true)", value, found)
	}

	logonField, ok := Lookup(ClassAuthentication, "logon_type_id")
	if !ok {
		t.Fatal("logon_type_id not found")
	}
	if err := logonField.Set(auth, "10"); err != nil {
		t.Fatalf("Set logon_type_id: %v", err)
	}
	if auth.LogonTypeID != LogonTypeRemoteInteractive {
		t.Fatalf("LogonTypeID = %v, want RemoteInteractive", auth.LogonTypeID)
	}
	if err := logonField.Set(auth, "6"); err == nil {
		t.Fatal("Set invalid logon_type_id succeeded")
	}

	base := &BaseEvent{}
	baseActivity, _ := Lookup(ClassBaseEvent, "activity_id")
	if err := baseActivity.Set(base, "99"); err != nil {
		t.Fatalf("Set base activity_id: %v", err)
	}
	if value, found := baseActivity.Get(base); !found || value != "99" {
		t.Fatalf("Get base activity_id = (%q, %v)", value, found)
	}
}

func TestCatalogUnmapped(t *testing.T) {
	field, ok := Lookup(ClassAuthentication, "unmapped.source_country")
	if !ok {
		t.Fatal("unmapped.source_country not found")
	}
	auth := &Authentication{}
	if err := field.Set(auth, " US "); err != nil {
		t.Fatalf("Set unmapped: %v", err)
	}
	if auth.Unmapped["source_country"] != "US" {
		t.Fatalf("Unmapped = %#v", auth.Unmapped)
	}
	if value, found := field.Get(auth); !found || value != "US" {
		t.Fatalf("Get unmapped = (%q, %v), want (US, true)", value, found)
	}
	host, _ := Lookup(ClassAuthentication, "unmapped.host")
	if err := host.Set(auth, "web01"); err != nil {
		t.Fatalf("Set second unmapped: %v", err)
	}
	if len(auth.Unmapped) != 2 {
		t.Fatalf("Unmapped = %#v, want two entries", auth.Unmapped)
	}
	baseField, ok := Lookup(ClassBaseEvent, "unmapped.source_country")
	if !ok {
		t.Fatal("base unmapped.source_country not found")
	}
	base := &BaseEvent{}
	if err := baseField.Set(base, "US"); err != nil {
		t.Fatalf("Set base unmapped: %v", err)
	}
	if base.Unmapped["source_country"] != "US" {
		t.Fatalf("Base unmapped = %#v", base.Unmapped)
	}
	tooLong := "unmapped." + "a" + strings.Repeat("b", 64)
	if _, ok := Lookup(ClassAuthentication, tooLong); ok {
		t.Fatal("Lookup accepted 65-character unmapped key")
	}
}

func TestCatalogLengthLimit(t *testing.T) {
	field, ok := Lookup(ClassAuthentication, "status_detail")
	if !ok {
		t.Fatal("status_detail not found")
	}
	auth := &Authentication{}
	if err := field.Set(auth, strings.Repeat("a", maxValueBytes)); err != nil {
		t.Fatalf("Set max length: %v", err)
	}
	if err := field.Set(auth, strings.Repeat("a", maxValueBytes+1)); err == nil {
		t.Fatal("Set over max length succeeded")
	}
}

func TestCatalogFields(t *testing.T) {
	authFields := Fields(ClassAuthentication)
	paths := make([]string, len(authFields))
	for index, field := range authFields {
		paths[index] = field.Path
	}
	if !slices.IsSorted(paths) {
		t.Fatalf("Fields(ClassAuthentication) not sorted: %v", paths)
	}
	for _, want := range []string{
		"actor.session.uid",
		"actor.user.name",
		"class_uid",
		"dst_endpoint.hostname",
		"dst_endpoint.ip",
		"dst_endpoint.port",
		"logon_type_id",
		"metadata.event_code",
		"metadata.logged_time",
		"metadata.product.name",
		"metadata.product.vendor_name",
		"metadata.uid",
		"metadata.version",
		"service.name",
		"session.uid",
		"src_endpoint.hostname",
		"src_endpoint.ip",
		"src_endpoint.port",
		"status_id",
		"status_detail",
		"time",
		"type_uid",
		"user.name",
		"user.uid",
	} {
		if !slices.Contains(paths, want) {
			t.Errorf("Fields(ClassAuthentication) missing %q", want)
		}
	}
	basePaths := make([]string, 0, len(Fields(ClassBaseEvent)))
	for _, field := range Fields(ClassBaseEvent) {
		basePaths = append(basePaths, field.Path)
	}
	if slices.Contains(basePaths, "user.name") {
		t.Fatal("Fields(ClassBaseEvent) contains user.name")
	}
	if !slices.Contains(basePaths, "metadata.product.vendor_name") {
		t.Fatal("Fields(ClassBaseEvent) missing metadata.product.vendor_name")
	}
	authFields[0].Path = "mutated"
	again := Fields(ClassAuthentication)
	if again[0].Path == "mutated" {
		t.Fatal("Fields returned a shared slice")
	}
	if got := Fields(ClassUID(9999)); got != nil {
		t.Fatalf("Fields(unknown) = %v, want nil", got)
	}
}

func TestEnumValidity(t *testing.T) {
	if !ClassAuthentication.Valid() || ClassUID(42).Valid() {
		t.Fatal("ClassUID.Valid mismatch")
	}
	if !TypeAuthenticationLogon.Valid() || TypeUID(123).Valid() {
		t.Fatal("TypeUID.Valid mismatch")
	}
	if !StatusFailure.Valid() || !StatusSuccess.Valid() || StatusID(3).Valid() {
		t.Fatal("StatusID.Valid mismatch")
	}
	for _, value := range []LogonTypeID{LogonTypeInteractive, LogonTypeNetwork, LogonTypeRemoteInteractive, LogonTypeOther} {
		if !value.Valid() {
			t.Errorf("LogonTypeID(%d).Valid() = false", value)
		}
	}
	if !AuthProtocolKerberos.Valid() || !AuthProtocolLDAP.Valid() || !AuthProtocolNTLM.Valid() {
		t.Fatal("AuthProtocolID.Valid mismatch")
	}
}

func TestGeneratorOutputIsDeterministic(t *testing.T) {
	tempDir := t.TempDir()
	runGenerator := func(typesPath, catalogPath string) {
		t.Helper()
		command := exec.Command(
			"go", "run", "./cmd/ocsfgen",
			"-schema", "schema/ocsf-schema.json",
			"-types", typesPath,
			"-catalog", catalogPath,
		)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("ocsfgen: %v\n%s", err, output)
		}
	}

	typesA := filepath.Join(tempDir, "types-a.go")
	catalogA := filepath.Join(tempDir, "catalog-a.go")
	typesB := filepath.Join(tempDir, "types-b.go")
	catalogB := filepath.Join(tempDir, "catalog-b.go")
	runGenerator(typesA, catalogA)
	runGenerator(typesB, catalogB)

	for _, pair := range [][2]string{
		{typesA, typesB},
		{catalogA, catalogB},
		{typesA, "types_gen.go"},
		{catalogA, "catalog_gen.go"},
	} {
		first, err := os.ReadFile(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		second, err := os.ReadFile(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, second) {
			t.Fatalf("generated files differ: %s and %s", pair[0], pair[1])
		}
	}
}

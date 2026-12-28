package ocsf

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAuthenticationJSONRoundTrip(t *testing.T) {
	eventTime := time.Date(2026, time.May, 11, 10, 1, 0, 123456789, time.UTC)
	event := NewAuthentication(eventTime, ActivityLogon)
	auth, ok := event.AsAuthentication()
	if !ok {
		t.Fatal("AsAuthentication() = false")
	}
	auth.User = User{Name: "alice", UID: "S-1-5-21"}
	auth.DstEndpoint = NetworkEndpoint{Hostname: "web01"}
	auth.SrcEndpoint = NetworkEndpoint{IP: "203.0.113.7", Port: 52114}
	auth.StatusID = StatusFailure
	auth.StatusDetail = "invalid credentials"
	auth.Service = Service{Name: "sshd"}
	auth.Actor = Actor{User: User{Name: "bob"}, Session: Session{UID: "session-1"}}
	auth.Unmapped = map[string]any{"source_country": "US"}

	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(encoded), "BaseEvent") {
		t.Fatalf("JSON contains embedded struct name: %s", encoded)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("Unmarshal raw: %v", err)
	}
	if got := raw["class_uid"]; got != float64(3002) {
		t.Fatalf("class_uid = %v, want 3002", got)
	}
	if got := raw["type_uid"]; got != float64(300201) {
		t.Fatalf("type_uid = %v, want 300201", got)
	}

	var decoded Event
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	decodedAuth, ok := decoded.AsAuthentication()
	if !ok {
		t.Fatal("decoded AsAuthentication() = false")
	}
	if decoded.ClassUID() != ClassAuthentication || decoded.TypeUID() != TypeAuthenticationLogon {
		t.Fatalf("class/type = (%d, %d)", decoded.ClassUID(), decoded.TypeUID())
	}
	wantTime := eventTime.UTC().Truncate(time.Millisecond)
	if !decoded.EventTime().Equal(wantTime) {
		t.Fatalf("EventTime() = %v, want %v", decoded.EventTime(), wantTime)
	}
	if decoded.EventTime().Location() != time.UTC {
		t.Fatalf("EventTime() location = %v, want UTC", decoded.EventTime().Location())
	}
	if !reflect.DeepEqual(decodedAuth, auth) {
		t.Fatalf("round-tripped Authentication differs\n got: %#v\nwant: %#v", decodedAuth, auth)
	}
}

func TestBaseEventJSONRoundTrip(t *testing.T) {
	eventTime := time.Date(2026, time.May, 11, 11, 0, 0, 0, time.UTC)
	event := NewBaseEvent(eventTime, SeverityHigh)
	base, ok := event.AsBaseEvent()
	if !ok {
		t.Fatal("AsBaseEvent() = false")
	}
	base.Message = "generic event"
	base.Unmapped = map[string]any{"k": "v"}
	base.Observables = []Observable{{Name: "message", Type: "String", TypeID: 1, Value: "generic event"}}

	if event.ClassUID() != ClassBaseEvent || event.TypeUID() != TypeBaseEventUnknown {
		t.Fatalf("class/type = (%d, %d)", event.ClassUID(), event.TypeUID())
	}
	if base.SeverityID != SeverityHigh {
		t.Fatalf("SeverityID = %v, want High", base.SeverityID)
	}
	if base.Metadata.Version != SchemaVersion() || base.Metadata.Version == "" {
		t.Fatalf("Metadata.Version = %q, want %q", base.Metadata.Version, SchemaVersion())
	}
	if base.Metadata.Product.VendorName == "" || base.Metadata.Product.Name == "" {
		t.Fatalf("Metadata.Product = %#v, want populated", base.Metadata.Product)
	}

	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var decoded Event
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if _, ok := decoded.AsBaseEvent(); !ok {
		t.Fatal("decoded AsBaseEvent() = false")
	}
	if _, ok := decoded.AsAuthentication(); ok {
		t.Fatal("decoded AsAuthentication() = true")
	}
	if !decoded.EventTime().Equal(eventTime) {
		t.Fatalf("EventTime() = %v, want %v", decoded.EventTime(), eventTime)
	}
	decodedBase, _ := decoded.AsBaseEvent()
	if !reflect.DeepEqual(decodedBase, base) {
		t.Fatalf("round-tripped BaseEvent differs\n got: %#v\nwant: %#v", decodedBase, base)
	}
}

func TestEventConstructorsDefaults(t *testing.T) {
	eventTime := time.Date(2026, time.May, 11, 12, 0, 0, 0, time.UTC)
	authEvent := NewAuthentication(eventTime, ActivityLogoff)
	auth, _ := authEvent.AsAuthentication()
	if auth.Time != eventTime.UnixMilli() {
		t.Fatalf("Time = %d, want %d", auth.Time, eventTime.UnixMilli())
	}
	if auth.ClassUID != ClassAuthentication || auth.CategoryUID != CategoryIAM {
		t.Fatalf("class/category = (%d, %d)", auth.ClassUID, auth.CategoryUID)
	}
	if auth.ActivityID != ActivityLogoff || auth.TypeUID != TypeAuthenticationLogoff {
		t.Fatalf("activity/type = (%d, %d)", auth.ActivityID, auth.TypeUID)
	}
	if auth.SeverityID != SeverityInformational {
		t.Fatalf("SeverityID = %d, want Informational", auth.SeverityID)
	}
	if auth.Metadata.Version != SchemaVersion() {
		t.Fatalf("Metadata.Version = %q, want %q", auth.Metadata.Version, SchemaVersion())
	}
	if auth.Metadata.Product.VendorName == "" || auth.Metadata.Product.Name == "" {
		t.Fatalf("Metadata.Product = %#v, want populated", auth.Metadata.Product)
	}

	baseEvent := NewBaseEvent(eventTime)
	base, _ := baseEvent.AsBaseEvent()
	if base.ClassUID != ClassBaseEvent || base.CategoryUID != CategoryUncategorized {
		t.Fatalf("class/category = (%d, %d)", base.ClassUID, base.CategoryUID)
	}
	if base.ActivityID != ActivityUnknown || base.TypeUID != TypeBaseEventUnknown {
		t.Fatalf("activity/type = (%d, %d)", base.ActivityID, base.TypeUID)
	}
	if base.SeverityID != SeverityInformational {
		t.Fatalf("SeverityID = %d, want Informational", base.SeverityID)
	}

	zeroTimeEvent := NewBaseEvent(time.Time{})
	zeroBase, _ := zeroTimeEvent.AsBaseEvent()
	if zeroBase.Time != 0 {
		t.Fatalf("zero time event Time = %d, want 0", zeroBase.Time)
	}
	if !zeroTimeEvent.EventTime().IsZero() {
		t.Fatalf("EventTime() = %v, want zero time", zeroTimeEvent.EventTime())
	}
}

func TestEventZeroValueAndInvalidJSON(t *testing.T) {
	var zero Event
	if !zero.IsZero() {
		t.Fatal("zero Event.IsZero() = false")
	}
	encoded, err := json.Marshal(zero)
	if err != nil {
		t.Fatalf("Marshal zero: %v", err)
	}
	if string(encoded) != "null" {
		t.Fatalf("zero Event JSON = %s, want null", encoded)
	}
	if err := json.Unmarshal([]byte("null"), &zero); err != nil {
		t.Fatalf("Unmarshal null: %v", err)
	}
	if !zero.IsZero() {
		t.Fatal("Event after null not zero")
	}

	for _, input := range []string{
		`{"class_uid":9999}`,
		`{"class_uid":"3002"}`,
		`{"time":1}`,
		`{"class_uid":3002}` + " trailing",
		`not-json`,
	} {
		var event Event
		if err := json.Unmarshal([]byte(input), &event); err == nil {
			t.Errorf("Unmarshal(%s) succeeded, want error", input)
		}
	}
	var missing Event
	if err := json.Unmarshal([]byte(`{"time":1778493660000}`), &missing); err == nil {
		t.Fatal("Unmarshal without class_uid succeeded")
	}
}

func TestCatalogSetsZeroEventEnvelope(t *testing.T) {
	var event Event
	userField, ok := Lookup(ClassAuthentication, "user.name")
	if !ok {
		t.Fatal("user.name not found")
	}
	if err := userField.Set(&event, " Alice "); err != nil {
		t.Fatalf("Set: %v", err)
	}
	auth, ok := event.AsAuthentication()
	if !ok {
		t.Fatal("Event not initialized as Authentication")
	}
	if auth.User.Name != "alice" {
		t.Fatalf("User.Name = %q, want alice", auth.User.Name)
	}
	value, found := userField.Get(&event)
	if !found || value != "alice" {
		t.Fatalf("Get = (%q, %v), want (alice, true)", value, found)
	}

	var baseEvent Event
	messageField, _ := Lookup(ClassBaseEvent, "message")
	if err := messageField.Set(&baseEvent, "hello"); err != nil {
		t.Fatalf("Set base message: %v", err)
	}
	base, ok := baseEvent.AsBaseEvent()
	if !ok {
		t.Fatal("Event not initialized as BaseEvent")
	}
	if base.Message != "hello" {
		t.Fatalf("Message = %q, want hello", base.Message)
	}
	authField, _ := Lookup(ClassAuthentication, "user.name")
	if err := authField.Set(&baseEvent, "alice"); err == nil {
		t.Fatal("Set authentication field on BaseEvent succeeded")
	}
}

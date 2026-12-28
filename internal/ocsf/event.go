package ocsf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

const (
	defaultProductVendor = "simple-siem"
	defaultProductName   = "simple-siem"
)

// Event is the OCSF envelope. It wraps one concrete class value (BaseEvent or
// Authentication) and marshals/unmarshals JSON by dispatching on class_uid.
type Event struct {
	value any
}

// NewBaseEvent builds a Base Event stamped with the required OCSF boilerplate.
func NewBaseEvent(eventTime time.Time, severity ...SeverityID) Event {
	severityID := SeverityInformational
	if len(severity) > 0 {
		severityID = severity[0]
	}
	base := &BaseEvent{
		Time:        epochMillis(eventTime),
		ClassUID:    ClassBaseEvent,
		CategoryUID: CategoryUncategorized,
		ActivityID:  ActivityUnknown,
		TypeUID:     TypeBaseEventUnknown,
		SeverityID:  severityID,
		Metadata:    defaultMetadata(),
	}
	return Event{value: base}
}

// NewAuthentication builds an Authentication event stamped with the required
// OCSF boilerplate for the supplied activity.
func NewAuthentication(eventTime time.Time, activityID ActivityID, severity ...SeverityID) Event {
	severityID := SeverityInformational
	if len(severity) > 0 {
		severityID = severity[0]
	}
	auth := &Authentication{
		BaseEvent: BaseEvent{
			Time:        epochMillis(eventTime),
			ClassUID:    ClassAuthentication,
			CategoryUID: CategoryIAM,
			ActivityID:  activityID,
			TypeUID:     TypeUID(int64(ClassAuthentication)*100 + int64(activityID)),
			SeverityID:  severityID,
			Metadata:    defaultMetadata(),
		},
	}
	return Event{value: auth}
}

func epochMillis(eventTime time.Time) int64 {
	if eventTime.IsZero() {
		return 0
	}
	return eventTime.UTC().UnixMilli()
}

func defaultMetadata() Metadata {
	return Metadata{
		Version: SchemaVersion(),
		Product: Product{
			VendorName: defaultProductVendor,
			Name:       defaultProductName,
		},
	}
}

// IsZero reports whether the envelope holds no class value.
func (event Event) IsZero() bool {
	if event.value == nil {
		return true
	}
	switch value := event.value.(type) {
	case *BaseEvent:
		return value == nil
	case *Authentication:
		return value == nil
	default:
		return false
	}
}

// Clone returns a copy of the envelope whose wrapped event and mutable maps
// and slices can be changed without affecting the original.
func (event Event) Clone() Event {
	switch value := event.value.(type) {
	case *BaseEvent:
		if value == nil {
			return Event{}
		}
		copied := *value
		copied.Unmapped = maps.Clone(value.Unmapped)
		copied.Observables = slices.Clone(value.Observables)
		return Event{value: &copied}
	case *Authentication:
		if value == nil {
			return Event{}
		}
		copied := *value
		copied.Unmapped = maps.Clone(value.Unmapped)
		copied.Observables = slices.Clone(value.Observables)
		return Event{value: &copied}
	default:
		return Event{}
	}
}

// EventTime returns the event timestamp at millisecond precision in UTC.
func (event Event) EventTime() time.Time {
	base := event.baseEvent()
	if base == nil || base.Time == 0 {
		return time.Time{}
	}
	return time.UnixMilli(base.Time).UTC()
}

// ClassUID returns the OCSF class UID of the wrapped event.
func (event Event) ClassUID() ClassUID {
	if base := event.baseEvent(); base != nil {
		return base.ClassUID
	}
	return ClassBaseEvent
}

// TypeUID returns the OCSF type UID of the wrapped event.
func (event Event) TypeUID() TypeUID {
	if base := event.baseEvent(); base != nil {
		return base.TypeUID
	}
	return TypeBaseEventUnknown
}

// AsAuthentication unwraps an Authentication event.
func (event Event) AsAuthentication() (*Authentication, bool) {
	auth, ok := event.value.(*Authentication)
	if !ok || auth == nil {
		return nil, false
	}
	return auth, true
}

// AsBaseEvent unwraps a Base Event.
func (event Event) AsBaseEvent() (*BaseEvent, bool) {
	base, ok := event.value.(*BaseEvent)
	if !ok || base == nil {
		return nil, false
	}
	return base, true
}

func (event Event) baseEvent() *BaseEvent {
	switch value := event.value.(type) {
	case *BaseEvent:
		return value
	case *Authentication:
		if value == nil {
			return nil
		}
		return &value.BaseEvent
	default:
		return nil
	}
}

func (event *Event) catalogBaseEvent() *BaseEvent {
	if event == nil {
		return nil
	}
	switch value := event.value.(type) {
	case *BaseEvent:
		return value
	case nil:
		base := &BaseEvent{}
		event.value = base
		return base
	default:
		return nil
	}
}

func (event *Event) catalogAuthentication() *Authentication {
	if event == nil {
		return nil
	}
	switch value := event.value.(type) {
	case *Authentication:
		return value
	case nil:
		auth := &Authentication{}
		event.value = auth
		return auth
	default:
		return nil
	}
}

// MarshalJSON encodes the wrapped class value as one OCSF JSON object.
func (event Event) MarshalJSON() ([]byte, error) {
	switch value := event.value.(type) {
	case nil:
		return []byte("null"), nil
	case *BaseEvent:
		if value == nil {
			return []byte("null"), nil
		}
		return json.Marshal(value)
	case *Authentication:
		if value == nil {
			return []byte("null"), nil
		}
		return json.Marshal(value)
	default:
		return nil, fmt.Errorf("unsupported OCSF event value %T", value)
	}
}

// UnmarshalJSON decodes one OCSF JSON object by dispatching on class_uid.
func (event *Event) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		event.value = nil
		return nil
	}
	var probe struct {
		ClassUID *int `json:"class_uid"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return fmt.Errorf("decode OCSF event: %w", err)
	}
	if probe.ClassUID == nil {
		return errors.New("decode OCSF event: class_uid is required")
	}
	switch ClassUID(*probe.ClassUID) {
	case ClassBaseEvent:
		var base BaseEvent
		if err := json.Unmarshal(trimmed, &base); err != nil {
			return fmt.Errorf("decode OCSF BaseEvent: %w", err)
		}
		event.value = &base
		return nil
	case ClassAuthentication:
		var auth Authentication
		if err := json.Unmarshal(trimmed, &auth); err != nil {
			return fmt.Errorf("decode OCSF Authentication: %w", err)
		}
		event.value = &auth
		return nil
	default:
		return fmt.Errorf("decode OCSF event: unsupported class_uid %d", *probe.ClassUID)
	}
}

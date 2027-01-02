package audit

import (
	"errors"
	"net"
	"time"
)

// Filter narrows an audit event list; zero values do not filter.
type Filter struct {
	EventName     string
	EventCategory string
	EventOutcome  string
	Outcomes      []string
	ActorID       string
	Action        string
	TargetType    string
	TargetID      string
	RequestID     string
	TraceID       string
	CreatedAfter  *time.Time
	CreatedBefore *time.Time
}

// Scope limits audit rows to resources visible to the caller. A zero Scope is
// unrestricted for internal callers such as personal login history; API
// readers construct one from the active policy and the actor roles.
type Scope struct {
	Active    bool
	Global    bool
	Condition func(alias string) (string, []any)
}

var ErrNotFound = errors.New("audit event not found")

// Event is one audit record. The database supplies ID and CreatedAt.
type Event struct {
	ID             string         `gorm:"column:id;default:uuidv7();->"`
	EventName      string         `gorm:"column:event_name"`
	EventCategory  string         `gorm:"column:event_category"`
	EventOutcome   string         `gorm:"column:event_outcome"`
	ActorType      string         `gorm:"column:actor_type"`
	ActorID        *string        `gorm:"column:actor_id"`
	ActorSessionID *string        `gorm:"column:actor_session_id"`
	RequestID      string         `gorm:"column:request_id"`
	TraceID        string         `gorm:"column:trace_id"`
	SourceIP       net.IP         `gorm:"column:source_ip"`
	TargetType     string         `gorm:"column:target_type"`
	TargetID       string         `gorm:"column:target_id"`
	Action         string         `gorm:"column:action"`
	Changes        map[string]any `gorm:"column:changes;serializer:json"`
	Redactions     []string       `gorm:"column:redactions;serializer:json"`
	CreatedAt      time.Time      `gorm:"column:created_at;default:now();autoCreateTime:false;->"`
}

func (Event) TableName() string {
	return "audit_events"
}

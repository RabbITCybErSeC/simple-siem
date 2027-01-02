// Package access validates canonical access tags, stores scoped grants, and
// evaluates tag-scoped resource requirements against PostgreSQL.
package access

import (
	"errors"
	"time"
)

// Classification says whether a stored resource snapshot can be evaluated.
// Anything other than ClassificationClassified fails closed.
type Classification string

const (
	ClassificationClassified   Classification = "CLASSIFIED"
	ClassificationUnclassified Classification = "UNCLASSIFIED"
	ClassificationInvalid      Classification = "INVALID"
)

// Action is one scoped permission evaluated against every required tag.
type Action string

const (
	ActionCaseRead  Action = "case:read"
	ActionCaseWrite Action = "case:write"
	ActionCaseClose Action = "case:close"
	ActionCaseMerge Action = "case:merge"
	ActionAlertRead Action = "alert:read"
)

const (
	PolicyStatePreview = "PREVIEW"
	PolicyStateActive  = "ACTIVE"

	MaxTagLength = 64
)

var (
	ErrInvalidTag          = errors.New("invalid access tag")
	ErrInvalidAction       = errors.New("invalid access action")
	ErrInvalidPolicy       = errors.New("invalid access policy")
	ErrRevisionConflict    = errors.New("access policy revision is stale")
	ErrUnknownRole         = errors.New("unknown role")
	ErrGrantExceedsCeiling = errors.New("grant exceeds built-in role ceiling")
)

// ActorScope is the allowlist of tags an actor may act on for each scoped
// action, evaluated from the active policy. A zero value is an inactive
// (PREVIEW) scope.
type ActorScope struct {
	active      bool
	allowedTags map[Action]string
}

// Snapshot is one resource's canonical access requirement. Tags are empty
// only when the classification is not CLASSIFIED.
type Snapshot struct {
	Classification Classification
	Tags           []string
}

// Grant allows one role to perform one action on resources carrying one tag.
type Grant struct {
	Role       string
	AccessTag  string
	Permission Action
}

// PolicyState is the singleton staged access policy.
type PolicyState struct {
	State     string
	Revision  int64
	UpdatedAt time.Time
	UpdatedBy *string
}

// AlertInventoryEntry groups historical alerts by detection, version, and
// stored classification.
type AlertInventoryEntry struct {
	DetectionID      string
	DetectionVersion string
	Classification   Classification
	Tags             []string
	Count            int64
}

// CaseInventoryEntry groups historical cases by detection and derived
// requirement.
type CaseInventoryEntry struct {
	DetectionID    string
	Classification Classification
	Tags           []string
	Count          int64
}

// Inventory is the read-only historical resource inventory used before any
// activation. It never maps or rewrites legacy records.
type Inventory struct {
	Alerts []AlertInventoryEntry
	Cases  []CaseInventoryEntry
}

// AffectedAccount is one active account that would lose at least one currently
// held scoped action under the current staged grants.
type AffectedAccount struct {
	UserID        string
	DisplayName   string
	Roles         []string
	DeniedActions []Action
}

// Preview is the read-only PREVIEW report bound to one policy revision.
type Preview struct {
	State            PolicyState
	Grants           []Grant
	Inventory        Inventory
	UnresolvedAlerts int64
	UnresolvedCases  int64
	AffectedAccounts []AffectedAccount
}

// Package access validates canonical access tags, stores scoped grants, and
// evaluates tag-scoped resource requirements against PostgreSQL.
package access

import (
	"errors"
	"net"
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

	ResourceCase  = "CASE"
	ResourceAlert = "ALERT"

	PolicyVersion          = 1
	MaxRoleNameLength      = 64
	MaxTagLength           = 64
	MaxPolicyYAMLBytes     = 32 << 10
	MaxPolicyRoles         = 100
	MaxPolicyGrants        = 1000
	MaxRecoveryReasonRunes = 500
)

var (
	ErrInvalidTag               = errors.New("invalid access tag")
	ErrInvalidAction            = errors.New("invalid access action")
	ErrInvalidPolicy            = errors.New("invalid access policy")
	ErrInvalidPolicyYAML        = errors.New("invalid access policy YAML")
	ErrUnsupportedPolicyVersion = errors.New("unsupported access policy version")
	ErrPolicyTooLarge           = errors.New("access policy exceeds size limit")
	ErrRoleInUse                = errors.New("role is assigned to users")
	ErrPolicyUnchanged          = errors.New("access policy has no changes")
	ErrPolicyAuditUnavailable   = errors.New("policy audit is unavailable")
	ErrRevisionConflict         = errors.New("access policy revision is stale")
	ErrUnknownRole              = errors.New("unknown role")
	ErrGrantExceedsCeiling      = errors.New("grant exceeds built-in role ceiling")
	ErrPolicyAlreadyActive      = errors.New("access policy is already active")
	ErrPreviewStale             = errors.New("access preview is stale")
	ErrConfirmationsRequired    = errors.New("activation confirmations are required")
	ErrInvalidMapping           = errors.New("invalid historical mapping")
	ErrMappingConfirmation      = errors.New("explicit classification confirmation is required")
	ErrNoEligibleMapping        = errors.New("no eligible legacy alerts match the reviewed mapping")
	ErrClassificationPreview    = errors.New("historical classification requires PREVIEW policy state")
	ErrForbidden                = errors.New("administrator role required")
	ErrRecoveryNotFound         = errors.New("recovery resource not found")
	ErrInvalidRecoveryReason    = errors.New("reason must be 1 to 500 characters without control characters")
	ErrRecoveryAuditUnavailable = errors.New("recovery audit is unavailable")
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

// TagGrants is the YAML/JSON grouping of permissions for one access tag.
type TagGrants struct {
	AccessTag   string   `json:"accessTag" yaml:"accessTag"`
	Permissions []Action `json:"permissions" yaml:"permissions"`
}

// RolePolicy is one role in the versioned policy document. Built-in roles
// keep their seeded global permissions; custom roles derive their global
// permissions from these scoped grants.
type RolePolicy struct {
	Name   string      `json:"name" yaml:"name"`
	Grants []TagGrants `json:"grants" yaml:"grants"`
}

// Policy is the versioned role and scoped-grant document exchanged as YAML and
// edited in the console. It never contains identities or credentials.
type Policy struct {
	Version int          `json:"version" yaml:"version"`
	Roles   []RolePolicy `json:"roles" yaml:"roles"`
}

// PolicyDiff describes the roles and grants added or removed by a proposal.
type PolicyDiff struct {
	AddedRoles    []string
	RemovedRoles  []string
	AddedGrants   []Grant
	RemovedGrants []Grant
}

// IsEmpty reports whether the proposal leaves the stored policy unchanged.
func (diff PolicyDiff) IsEmpty() bool {
	return len(diff.AddedRoles) == 0 && len(diff.RemovedRoles) == 0 &&
		len(diff.AddedGrants) == 0 && len(diff.RemovedGrants) == 0
}

// PolicyAccountImpact is one active account whose effective scoped grants
// would change if a proposed policy were applied.
type PolicyAccountImpact struct {
	UserID        string
	DisplayName   string
	Roles         []string
	AddedGrants   []Grant
	RemovedGrants []Grant
}

// PolicyPreview is a read-only preview of a staged policy change, bound to
// the current policy revision and the proposed document.
type PolicyPreview struct {
	State            PolicyState
	Current          Policy
	Proposed         Policy
	Stale            bool
	Diff             PolicyDiff
	AffectedAccounts []PolicyAccountImpact
	Fingerprint      string
}

// PolicyActor is the authenticated administrator and request metadata of a
// policy write or activation.
type PolicyActor struct {
	UserID    string
	SessionID string
	RequestID string
	SourceIP  net.IP
}

// PolicyState is the singleton staged access policy.
type PolicyState struct {
	State                 string
	Revision              int64
	UpdatedAt             time.Time
	UpdatedBy             *string
	ActivatedAt           *time.Time
	ActivatedBy           *string
	ActivationFingerprint *string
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

// PolicySnapshot is a consistent read of the staged policy, its bounded YAML
// export, and the current activation preview at one database snapshot.
type PolicySnapshot struct {
	State   PolicyState
	Policy  Policy
	YAML    string
	Preview Preview
}

// Preview is the read-only PREVIEW report bound to one policy revision.
type Preview struct {
	State            PolicyState
	Grants           []Grant
	Inventory        Inventory
	UnresolvedAlerts int64
	UnresolvedCases  int64
	AffectedAccounts []AffectedAccount
	Fingerprint      string
}

// HistoricalMappingRule is one explicit, reviewed classification for legacy
// records of a detection version. It never comes from current YAML.
type HistoricalMappingRule struct {
	DetectionID      string
	DetectionVersion string
	AccessTags       []string
}

// HistoricalMappingEntry reports the eligible legacy records a rule would
// classify and the same-key unresolved records it deliberately excludes.
type HistoricalMappingEntry struct {
	DetectionID      string
	DetectionVersion string
	AccessTags       []string
	UnresolvedAlerts int64
	UnresolvedCases  int64
	ExcludedAlerts   int64
}

// HistoricalMappingPreview is a read-only report of what explicit rules would
// cover. It writes no snapshots and changes no policy state.
type HistoricalMappingPreview struct {
	State                    string
	Revision                 int64
	Fingerprint              string
	Rules                    []HistoricalMappingEntry
	UncoveredAlerts          int64
	ResolvableCases          int64
	RemainingUnresolvedCases int64
}

// HistoricalMappingApplyRequest binds one confirmed classification to an
// exact reviewed preview and policy revision.
type HistoricalMappingApplyRequest struct {
	ExpectedRevision      int64
	PreviewFingerprint    string
	Rules                 []HistoricalMappingRule
	ConfirmClassification bool
}

// HistoricalMappingAppliedRule reports the eligible alerts one rule classified.
type HistoricalMappingAppliedRule struct {
	DetectionID      string
	DetectionVersion string
	AccessTags       []string
	ClassifiedAlerts int64
}

// HistoricalMappingApplication is the result of one atomic classification.
// Replayed reports an exact idempotent repeat that changed nothing.
type HistoricalMappingApplication struct {
	Replayed         bool
	ClassifiedAlerts int64
	Rules            []HistoricalMappingAppliedRule
}

// ActivationRequest binds an activation to a reviewed policy revision and
// preview report, with explicit operator confirmations.
type ActivationRequest struct {
	ExpectedRevision       int64
	PreviewFingerprint     string
	ConfirmAccessLoss      bool
	ConfirmWritersUpgraded bool
}

// RecoveryActor is the authenticated operator and request metadata of a
// recovery read.
type RecoveryActor struct {
	UserID    string
	SessionID string
	RequestID string
	SourceIP  net.IP
}

// RecoveredCase is the bounded case payload of an administrator recovery read.
type RecoveredCase struct {
	ID                   string     `json:"id"`
	CaseNumber           int64      `json:"caseNumber"`
	Title                string     `json:"title"`
	Status               string     `json:"status"`
	Severity             string     `json:"severity"`
	Outcome              *string    `json:"outcome"`
	ClosureReason        *string    `json:"closureReason"`
	FirstEventAt         time.Time  `json:"firstEventAt"`
	LastEventAt          time.Time  `json:"lastEventAt"`
	CreatedAt            time.Time  `json:"createdAt"`
	LastActivityAt       time.Time  `json:"lastActivityAt"`
	ClosedAt             *time.Time `json:"closedAt"`
	Version              int        `json:"version"`
	AccessClassification string     `json:"accessClassification"`
	AccessTags           []string   `json:"accessTags"`
}

// RecoveredAlert is the bounded alert payload of an administrator recovery
// read. It deliberately omits evidence, identity, subject, and linked cases.
type RecoveredAlert struct {
	ID                   string    `json:"id"`
	Title                string    `json:"title"`
	Severity             string    `json:"severity"`
	Status               string    `json:"status"`
	DetectionID          string    `json:"detectionId"`
	DetectionVersion     string    `json:"detectionVersion"`
	EvidenceCount        int       `json:"evidenceCount"`
	OccurrenceCount      int       `json:"occurrenceCount"`
	FirstEventAt         time.Time `json:"firstEventAt"`
	LastEventAt          time.Time `json:"lastEventAt"`
	CreatedAt            time.Time `json:"createdAt"`
	AccessClassification string    `json:"accessClassification"`
	AccessTags           []string  `json:"accessTags"`
}

// RecoveryRead is one successful, audited, single-resource recovery read.
type RecoveryRead struct {
	ResourceType string          `json:"resourceType"`
	Case         *RecoveredCase  `json:"case,omitempty"`
	Alert        *RecoveredAlert `json:"alert,omitempty"`
}

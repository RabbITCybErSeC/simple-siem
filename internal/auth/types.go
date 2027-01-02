// Package auth holds users, identities, passwords, and sessions.
package auth

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"
)

const (
	ProviderLocal     = "local"
	StatusActive      = "ACTIVE"
	StatusDisabled    = "DISABLED"
	StatusInvited     = "INVITED"
	RoleAdmin         = "ADMIN"
	RoleGlobalAuditor = "GLOBAL_AUDITOR"
)

// User is one person who can sign in. The database supplies ID, CreatedAt,
// and UpdatedAt.
type User struct {
	ID          string     `gorm:"column:id;default:uuidv7();->"`
	Email       string     `gorm:"column:email"`
	DisplayName string     `gorm:"column:display_name"`
	Status      string     `gorm:"column:status"`
	OnCall      bool       `gorm:"column:on_call"`
	LastLoginAt *time.Time `gorm:"column:last_login_at"`
	CreatedAt   time.Time  `gorm:"column:created_at;default:now();autoCreateTime:false;->"`
	UpdatedAt   time.Time  `gorm:"column:updated_at;default:now();autoUpdateTime:false;->"`
	Version     int        `gorm:"column:version;default:1"`
}

func (User) TableName() string {
	return "users"
}

// Identity links a user to an authentication provider. The database supplies
// ID, CreatedAt, and UpdatedAt.
type Identity struct {
	ID           string     `gorm:"column:id;default:uuidv7();->"`
	UserID       string     `gorm:"column:user_id"`
	Provider     string     `gorm:"column:provider"`
	Subject      string     `gorm:"column:subject"`
	PasswordHash *string    `gorm:"column:password_hash"`
	LastUsedAt   *time.Time `gorm:"column:last_used_at"`
	CreatedAt    time.Time  `gorm:"column:created_at;default:now();autoCreateTime:false;->"`
	UpdatedAt    time.Time  `gorm:"column:updated_at;default:now();autoUpdateTime:false;->"`
	Version      int        `gorm:"column:version;default:1"`
}

func (Identity) TableName() string {
	return "user_identities"
}

// Session is one bearer token. Only the token hash is stored. The database
// supplies ID, CreatedAt, and LastUsedAt.
type Session struct {
	ID                string    `gorm:"column:id;default:uuidv7();->"`
	UserID            string    `gorm:"column:user_id"`
	TokenHash         []byte    `gorm:"column:token_hash"`
	AuthProvider      string    `gorm:"column:auth_provider"`
	CreatedAt         time.Time `gorm:"column:created_at;default:now();autoCreateTime:false;->"`
	LastUsedAt        time.Time `gorm:"column:last_used_at;default:now();autoCreateTime:false;->"`
	IdleExpiresAt     time.Time `gorm:"column:idle_expires_at"`
	AbsoluteExpiresAt time.Time `gorm:"column:absolute_expires_at"`
	ClientIP          net.IP    `gorm:"column:client_ip"`
	UserAgent         string    `gorm:"column:user_agent"`
}

func (Session) TableName() string {
	return "sessions"
}

// LoginAttempt is one login outcome, kept for rate limiting. The database
// supplies ID and CreatedAt.
type LoginAttempt struct {
	ID        string    `gorm:"column:id;default:uuidv7();->"`
	EmailHash []byte    `gorm:"column:email_hash"`
	ClientIP  net.IP    `gorm:"column:client_ip"`
	Succeeded bool      `gorm:"column:succeeded"`
	CreatedAt time.Time `gorm:"column:created_at;default:now();autoCreateTime:false;->"`
}

func (LoginAttempt) TableName() string {
	return "login_attempts"
}

type LoginRequest struct {
	Email    string
	Password string
}

type ExternalIdentity struct {
	Provider          string
	Subject           string
	CredentialVersion int
}

// IdentityProvider proves who a person is; the Service turns the result into a session.
type IdentityProvider interface {
	Name() string
	Authenticate(ctx context.Context, request LoginRequest) (ExternalIdentity, error)
}

type Actor struct {
	UserID      string
	SessionID   string
	Email       string
	DisplayName string
	Roles       []string
	Permissions []string
}

// Can reports whether the actor's roles grant the permission.
func (actor Actor) Can(permission string) bool {
	return slices.Contains(actor.Permissions, permission)
}

type Settings struct {
	IdleTimeout      time.Duration
	AbsoluteLifetime time.Duration
}

type ClientInfo struct {
	IP        net.IP
	UserAgent string
	RequestID string
}

type LoginResult struct {
	Token     string
	ExpiresAt time.Time
	User      User
	Roles     []string
}

// SessionInfo is one live session of the current user, without token data.
type SessionInfo struct {
	ID                string
	CreatedAt         time.Time
	LastUsedAt        time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	ClientIP          *string
	UserAgent         string
	AuthProvider      string
	Current           bool
}

// UserFilter narrows a user list; an empty status means every status.
type UserFilter struct {
	Status   string
	Page     int
	PageSize int
}

// UpdateProfileRequest changes only the signed-in user's display name.
type UpdateProfileRequest struct {
	DisplayName *string
	Version     int
}

// Avatar limits are exported so the HTTP handler validates the same byte cap
// before decoding the request body.
const (
	MaxAvatarImageBytes  = 1 << 20
	MaxAvatarPixels      = 1_000_000
	MaxAvatarDimension   = 2048
	MaxAvatarStoredBytes = 4 << 20
)

// Avatar is one user's re-encoded PNG photo.
type Avatar struct {
	Image     []byte
	UpdatedAt time.Time
}

// LoginHistoryEntry is one attributable sign-in outcome for the signed-in
// user. Missing historical fields stay nil so clients can show them as
// unavailable.
type LoginHistoryEntry struct {
	ID        string
	CreatedAt time.Time
	Outcome   string
	ClientIP  *string
	UserAgent *string
}

// Directory limits are exported so the HTTP handler validates the same
// values the service accepts.
const (
	DefaultDirectoryLimit   = 20
	MaxDirectoryQueryRunes  = 100
	MaxDirectoryIDs         = 50
	MaxDirectoryLimit       = 50
	MaxLoginHistoryPageSize = 100
)

// DirectoryFilter narrows the user directory. Query and IDs are mutually
// exclusive; a zero Limit means the default page size.
type DirectoryFilter struct {
	Query string
	IDs   []string
	Limit int
}

// DirectoryEntry is one user in the directory, with only the fields a picker
// needs.
type DirectoryEntry struct {
	ID          string `gorm:"column:id"`
	DisplayName string `gorm:"column:display_name"`
	Status      string `gorm:"column:status"`
}

// UserWithRoles is one user and the names of the roles assigned to them.
type UserWithRoles struct {
	User  User
	Roles []string
}

// RoleGrant is one scoped access tag and permission held by a role.
type RoleGrant struct {
	AccessTag  string
	Permission string
}

// RoleWithPermissions is one role, its global permissions, its built-in
// status, and its scoped access grants.
type RoleWithPermissions struct {
	Name        string
	Description string
	Permissions []string
	BuiltIn     bool
	Grants      []RoleGrant
}

type CreateUserRequest struct {
	Email       string
	DisplayName string
	Roles       []string
}

type UpdateUserRequest struct {
	Email       *string
	DisplayName *string
	Version     int
}

var (
	ErrInvalidCredentials     = errors.New("invalid email or password")
	ErrUnauthenticated        = errors.New("authentication required")
	ErrPasswordLength         = errors.New("password must be 12 to 128 characters")
	ErrInvalidEmail           = errors.New("email must be a plain ASCII address of 3 to 254 characters")
	ErrInvalidDisplayName     = errors.New("display name must be 1 to 200 characters without control characters")
	ErrUserExists             = errors.New("a user with this email already exists")
	ErrUserNotFound           = errors.New("no user with this email")
	ErrInvalidDirectoryFilter = errors.New("invalid directory filter")
)

var (
	ErrVersionConflict   = errors.New("the user was changed by someone else")
	ErrStateConflict     = errors.New("state conflict")
	ErrForbidden         = errors.New("only an admin can change an admin")
	ErrRoleEscalation    = errors.New("role assignment exceeds the actor's permissions")
	ErrUnknownRole       = errors.New("unknown role")
	ErrInvalidResetToken = errors.New("invalid or expired token")
	ErrInvalidStatus     = errors.New("status must be ACTIVE, DISABLED, or INVITED")
	ErrSessionNotFound   = errors.New("session not found")
	ErrAvatarTooLarge    = errors.New("image must be 1 MB or smaller")
	ErrAvatarFormat      = errors.New("image must be a PNG, JPEG, or GIF")
	ErrAvatarDimensions  = errors.New("image dimensions are too large")
	ErrAvatarInvalid     = errors.New("image could not be decoded")
	ErrAvatarNotFound    = errors.New("avatar not found")
)

// RateLimitedError is returned when too many logins failed recently.
type RateLimitedError struct {
	RetryAfter time.Duration
}

func (rateLimited RateLimitedError) Error() string {
	return "too many failed logins"
}

// PurgeResult is the number of stale rows PurgeExpired deleted per table.
type PurgeResult struct {
	LoginAttempts int64
	Sessions      int64
	ResetTokens   int64
}

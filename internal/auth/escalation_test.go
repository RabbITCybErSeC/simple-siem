package auth

import (
	"context"
	"errors"
	"slices"
	"testing"

	"gorm.io/gorm"
)

func insertCustomRole(t *testing.T, database *gorm.DB, name string, permissions ...string) {
	t.Helper()
	if err := database.Exec(
		"INSERT INTO roles (name, description) VALUES (?, ?)", name, name,
	).Error; err != nil {
		t.Fatalf("insert role %s: %v", name, err)
	}
	for _, permission := range permissions {
		if err := database.Exec(
			"INSERT INTO role_permissions (role_name, permission) VALUES (?, ?)", name, permission,
		).Error; err != nil {
			t.Fatalf("grant %s to %s: %v", permission, name, err)
		}
	}
}

func actorWithRoles(user UserWithRoles, roles ...string) Actor {
	actor := testActorFor(user.User)
	actor.Roles = roles
	return actor
}

func TestNonAdminCannotMutateGlobalAuditorAccounts(t *testing.T) {
	test := newTestService(t)
	insertHelpdeskRole(t, test.database)
	admin := test.createAdmin(t, testEmail)
	adminActor := testActorFor(admin)
	helpdesk := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "helpdesk-global-auditor@example.com", DisplayName: "Help Desk", Roles: []string{"HELPDESK"},
	})
	if err := test.database.Exec(
		"UPDATE users SET status = ? WHERE id = ?", StatusActive, helpdesk.User.ID,
	).Error; err != nil {
		t.Fatalf("activate helpdesk: %v", err)
	}
	auditor := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "global-auditor-target@example.com", DisplayName: "Global Auditor",
		Roles: []string{RoleGlobalAuditor},
	})
	actor := actorWithRoles(helpdesk, "HELPDESK")
	ctx := context.Background()

	if _, _, err := test.service.CreateResetToken(ctx, actor, testClient(), auditor.User.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("CreateResetToken for a global auditor by a non-admin = %v, want ErrForbidden", err)
	}
	if got := countRows(t, test.database, "password_reset_tokens"); got != 0 {
		t.Errorf("reset tokens = %d after the refusal, want 0", got)
	}
	if _, err := test.service.DisableUser(ctx, actor, testClient(), auditor.User.ID, auditor.User.Version); !errors.Is(err, ErrForbidden) {
		t.Errorf("DisableUser on a global auditor by a non-admin = %v, want ErrForbidden", err)
	}
	stored := storedUser(t, test.database, auditor.User.ID)
	if stored.Status != auditor.User.Status || stored.Version != auditor.User.Version {
		t.Errorf("global auditor after the refused disable = %+v, want %s at version %d",
			stored, auditor.User.Status, auditor.User.Version)
	}
	if events := eventsNamed(t, test.database, auditor.User.ID,
		"simple_siem.auth.password_reset_created"); len(events) != 0 {
		t.Errorf("a refused reset token wrote %d audit events, want 0", len(events))
	}
	if events := eventsNamed(t, test.database, auditor.User.ID,
		"simple_siem.user.disabled"); len(events) != 0 {
		t.Errorf("a refused disable wrote %d audit events, want 0", len(events))
	}
}

func TestRoleAssignmentRejectsScopedGrantEscalation(t *testing.T) {
	test := newTestService(t)
	insertCustomRole(t, test.database, "IDENTITY_ASSIGNER",
		"role:assign", "user:read", "user:write", "case:read")
	insertCustomRole(t, test.database, "HR_READER", "case:read")
	insertCustomRole(t, test.database, "IDENTITY_READER", "case:read")
	for _, grant := range []struct {
		role       string
		accessTag  string
		permission string
	}{
		{"IDENTITY_ASSIGNER", "identity", "case:read"},
		{"HR_READER", "hr", "case:read"},
		{"IDENTITY_READER", "identity", "case:read"},
	} {
		if err := test.database.Exec(
			"INSERT INTO access_grants (role_name, access_tag, permission) VALUES (?, ?, ?)",
			grant.role, grant.accessTag, grant.permission,
		).Error; err != nil {
			t.Fatalf("grant %s %s to %s: %v", grant.accessTag, grant.permission, grant.role, err)
		}
	}
	admin := test.createAdmin(t, testEmail)
	adminActor := testActorFor(admin)
	assigner := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "identity-assigner@example.com", DisplayName: "Identity Assigner",
		Roles: []string{"IDENTITY_ASSIGNER"},
	})
	if err := test.database.Exec(
		"UPDATE users SET status = ? WHERE id = ?", StatusActive, assigner.User.ID,
	).Error; err != nil {
		t.Fatalf("activate identity assigner: %v", err)
	}
	target := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "scoped-target@example.com", DisplayName: "Scoped Target",
	})
	actor := actorWithRoles(assigner, "IDENTITY_ASSIGNER")
	ctx := context.Background()

	if _, err := test.service.AssignRole(ctx, actor, testClient(), target.User.ID, "HR_READER"); !errors.Is(err, ErrRoleEscalation) {
		t.Errorf("AssignRole with an hr grant by an identity-only actor = %v, want ErrRoleEscalation", err)
	}
	stored, err := test.service.GetUser(ctx, target.User.ID)
	if err != nil {
		t.Fatalf("GetUser after refusal: %v", err)
	}
	if len(stored.Roles) != 0 {
		t.Errorf("refused scoped assignment changed target roles to %v", stored.Roles)
	}
	if _, err := test.service.CreateUser(ctx, actor, testClient(), CreateUserRequest{
		Email: "scoped-created@example.com", DisplayName: "Scoped Created",
		Roles: []string{"HR_READER"},
	}); !errors.Is(err, ErrRoleEscalation) {
		t.Errorf("CreateUser with an hr grant by an identity-only actor = %v, want ErrRoleEscalation", err)
	}
	if got := countRows(t, test.database, "users"); got != 3 {
		t.Errorf("users after refused scoped creation = %d, want 3", got)
	}
	if _, err := test.service.AssignRole(ctx, actor, testClient(), target.User.ID, "IDENTITY_READER"); err != nil {
		t.Fatalf("AssignRole with a matching identity grant = %v", err)
	}
}

func TestRoleAssignmentRejectsPrivilegeEscalationAndSelfAssignment(t *testing.T) {
	test := newTestService(t)
	insertHelpdeskRole(t, test.database)
	admin := test.createAdmin(t, testEmail)
	adminActor := testActorFor(admin)
	helpdesk := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "helpdesk@example.com", DisplayName: "Help Desk", Roles: []string{"HELPDESK"},
	})
	target := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "target@example.com", DisplayName: "Target",
	})
	auditorTarget := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "auditor-target@example.com", DisplayName: "Auditor Target", Roles: []string{"GLOBAL_AUDITOR"},
	})
	actor := actorWithRoles(helpdesk, "HELPDESK")
	ctx := context.Background()

	tests := []struct {
		name   string
		call   func() error
		want   error
		target string
	}{
		{
			name: "helpdesk assigns a role with permissions it lacks",
			call: func() error {
				_, err := test.service.AssignRole(ctx, actor, testClient(), target.User.ID, "ANALYST")
				return err
			},
			want:   ErrRoleEscalation,
			target: target.User.ID,
		},
		{
			name: "helpdesk assigns itself a role with permissions it lacks",
			call: func() error {
				_, err := test.service.AssignRole(ctx, actor, testClient(), helpdesk.User.ID, "READ_ONLY")
				return err
			},
			want:   ErrRoleEscalation,
			target: helpdesk.User.ID,
		},
		{
			name: "helpdesk cannot grant the global auditor role",
			call: func() error {
				_, err := test.service.AssignRole(ctx, actor, testClient(), target.User.ID, "GLOBAL_AUDITOR")
				return err
			},
			want:   ErrForbidden,
			target: target.User.ID,
		},
		{
			name: "helpdesk cannot grant the admin role",
			call: func() error {
				_, err := test.service.AssignRole(ctx, actor, testClient(), target.User.ID, RoleAdmin)
				return err
			},
			want:   ErrForbidden,
			target: target.User.ID,
		},
		{
			name: "helpdesk cannot remove the global auditor role",
			call: func() error {
				_, err := test.service.RemoveRole(ctx, actor, testClient(), auditorTarget.User.ID, "GLOBAL_AUDITOR")
				return err
			},
			want:   ErrForbidden,
			target: auditorTarget.User.ID,
		},
		{
			name: "helpdesk cannot create a user with a role it lacks",
			call: func() error {
				_, err := test.service.CreateUser(ctx, actor, testClient(), CreateUserRequest{
					Email: "escalated@example.com", DisplayName: "Escalated", Roles: []string{"ANALYST"},
				})
				return err
			},
			want: ErrRoleEscalation,
		},
		{
			name: "helpdesk cannot create a global auditor",
			call: func() error {
				_, err := test.service.CreateUser(ctx, actor, testClient(), CreateUserRequest{
					Email: "escalated-auditor@example.com", DisplayName: "Escalated Auditor",
					Roles: []string{"GLOBAL_AUDITOR"},
				})
				return err
			},
			want: ErrForbidden,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			err := testCase.call()
			if !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want %v", err, testCase.want)
			}
			if testCase.target == "" {
				return
			}
			stored, loadErr := test.service.GetUser(ctx, testCase.target)
			if loadErr != nil {
				t.Fatalf("GetUser after refusal: %v", loadErr)
			}
			if testCase.target == target.User.ID && len(stored.Roles) != 0 {
				t.Errorf("refused grant changed target roles to %v", stored.Roles)
			}
			if testCase.target == helpdesk.User.ID && !slices.Equal(stored.Roles, []string{"HELPDESK"}) {
				t.Errorf("refused self grant changed helpdesk roles to %v", stored.Roles)
			}
			if testCase.target == auditorTarget.User.ID && !slices.Contains(stored.Roles, "GLOBAL_AUDITOR") {
				t.Errorf("refused removal changed auditor roles to %v", stored.Roles)
			}
		})
	}

	var escalated int64
	if err := test.database.Raw(
		"SELECT count(*) FROM users WHERE email LIKE 'escalated%@example.com'",
	).Scan(&escalated).Error; err != nil {
		t.Fatalf("count escalated users: %v", err)
	}
	if escalated != 0 {
		t.Errorf("refused creations left %d users, want 0", escalated)
	}
	if events := eventsNamed(t, test.database, target.User.ID, "simple_siem.role.assigned"); len(events) != 0 {
		t.Errorf("refused assignments wrote %d role audit events, want 0", len(events))
	}
}

func TestAssignRoleRejectsAlreadyHeldRoleWithoutGrantOrForSelf(t *testing.T) {
	test := newTestService(t)
	insertHelpdeskRole(t, test.database)
	admin := test.createAdmin(t, testEmail)
	adminActor := testActorFor(admin)
	helpdesk := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "helpdesk-held@example.com", DisplayName: "Help Desk", Roles: []string{"HELPDESK"},
	})
	target := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "held-analyst@example.com", DisplayName: "Held Analyst", Roles: []string{"ANALYST"},
	})
	actor := actorWithRoles(helpdesk, "HELPDESK")
	ctx := context.Background()

	if _, err := test.service.AssignRole(ctx, actor, testClient(), target.User.ID, "ANALYST"); !errors.Is(err, ErrRoleEscalation) {
		t.Errorf("AssignRole of an already-held role by an actor lacking its permissions = %v, want ErrRoleEscalation", err)
	}
	if _, err := test.service.AssignRole(ctx, actor, testClient(), helpdesk.User.ID, "HELPDESK"); !errors.Is(err, ErrRoleEscalation) {
		t.Errorf("AssignRole of an already-held role to self by a non-admin = %v, want ErrRoleEscalation", err)
	}
	storedTarget, err := test.service.GetUser(ctx, target.User.ID)
	if err != nil {
		t.Fatalf("GetUser(target): %v", err)
	}
	if !slices.Equal(storedTarget.Roles, []string{"ANALYST"}) {
		t.Errorf("target roles after refused assignment = %v, want [ANALYST]", storedTarget.Roles)
	}
	storedHelpdesk, err := test.service.GetUser(ctx, helpdesk.User.ID)
	if err != nil {
		t.Fatalf("GetUser(helpdesk): %v", err)
	}
	if !slices.Equal(storedHelpdesk.Roles, []string{"HELPDESK"}) {
		t.Errorf("helpdesk roles after refused self-assignment = %v, want [HELPDESK]", storedHelpdesk.Roles)
	}
	if events := eventsNamed(t, test.database, target.User.ID, "simple_siem.role.assigned"); len(events) != 0 {
		t.Errorf("refused already-held assignment wrote %d audit events, want 0", len(events))
	}
}

func TestRoleAssignmentCeilingAllowsSubsetButAdminControlsGlobalAuditor(t *testing.T) {
	test := newTestService(t)
	insertCustomRole(t, test.database, "MANAGER", "role:assign", "user:read", "user:write")
	insertCustomRole(t, test.database, "SUB_READER", "user:read")
	admin := test.createAdmin(t, testEmail)
	adminActor := testActorFor(admin)
	manager := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "manager@example.com", DisplayName: "Manager", Roles: []string{"MANAGER"},
	})
	if err := test.database.Exec(
		"UPDATE users SET status = ? WHERE id = ?", StatusActive, manager.User.ID,
	).Error; err != nil {
		t.Fatalf("activate manager: %v", err)
	}
	target := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "subset-target@example.com", DisplayName: "Subset Target",
	})
	actor := actorWithRoles(manager, "MANAGER")
	ctx := context.Background()

	assigned, err := test.service.AssignRole(ctx, actor, testClient(), target.User.ID, "SUB_READER")
	if err != nil {
		t.Fatalf("manager assigning a permission subset = %v", err)
	}
	if !slices.Equal(assigned.Roles, []string{"SUB_READER"}) {
		t.Errorf("assigned roles = %v, want [SUB_READER]", assigned.Roles)
	}
	created, err := test.service.CreateUser(ctx, actor, testClient(), CreateUserRequest{
		Email: "subset-created@example.com", DisplayName: "Subset Created", Roles: []string{"SUB_READER"},
	})
	if err != nil {
		t.Fatalf("manager creating a permission subset user = %v", err)
	}
	if !slices.Equal(created.Roles, []string{"SUB_READER"}) {
		t.Errorf("created roles = %v, want [SUB_READER]", created.Roles)
	}
	if _, err := test.service.AssignRole(ctx, actor, testClient(), manager.User.ID, "SUB_READER"); !errors.Is(err, ErrRoleEscalation) {
		t.Errorf("manager self-assignment = %v, want ErrRoleEscalation", err)
	}

	insertCustomRole(t, test.database, "AUDIT_ASSIGNER", "role:assign", "audit:read")
	auditAssigner := createUser(t, test.service, adminActor, CreateUserRequest{
		Email: "audit-assigner@example.com", DisplayName: "Audit Assigner", Roles: []string{"AUDIT_ASSIGNER"},
	})
	if err := test.database.Exec(
		"UPDATE users SET status = ? WHERE id = ?", StatusActive, auditAssigner.User.ID,
	).Error; err != nil {
		t.Fatalf("activate audit assigner: %v", err)
	}
	if _, err := test.service.AssignRole(ctx, actorWithRoles(auditAssigner, "AUDIT_ASSIGNER"),
		testClient(), target.User.ID, "GLOBAL_AUDITOR"); !errors.Is(err, ErrForbidden) {
		t.Errorf("non-admin global auditor assignment = %v, want ErrForbidden", err)
	}

	globalAuditor, err := test.service.AssignRole(ctx, adminActor, testClient(), target.User.ID, "GLOBAL_AUDITOR")
	if err != nil {
		t.Fatalf("admin global auditor assignment = %v", err)
	}
	if !slices.Contains(globalAuditor.Roles, "GLOBAL_AUDITOR") {
		t.Errorf("target roles = %v, want GLOBAL_AUDITOR", globalAuditor.Roles)
	}
	if _, err := test.service.AssignRole(ctx, adminActor, testClient(), admin.ID, "GLOBAL_AUDITOR"); err != nil {
		t.Fatalf("admin self-assignment of global auditor = %v", err)
	}
	removed, err := test.service.RemoveRole(ctx, adminActor, testClient(), target.User.ID, "GLOBAL_AUDITOR")
	if err != nil {
		t.Fatalf("admin remove global auditor = %v", err)
	}
	if slices.Contains(removed.Roles, "GLOBAL_AUDITOR") {
		t.Errorf("roles after removal = %v, want GLOBAL_AUDITOR gone", removed.Roles)
	}

	err = test.database.Exec(
		"INSERT INTO access_grants (role_name, access_tag, permission) VALUES ('GLOBAL_AUDITOR', 'identity', 'case:read')",
	).Error
	if err == nil {
		t.Error("scoped grant for GLOBAL_AUDITOR succeeded, want built-in ceiling rejection")
	}
}

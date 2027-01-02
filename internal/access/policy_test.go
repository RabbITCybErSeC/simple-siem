package access_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

func tagGrants(tag string, permissions ...access.Action) access.TagGrants {
	return access.TagGrants{AccessTag: tag, Permissions: permissions}
}

func policyRole(name string, grants ...access.TagGrants) access.RolePolicy {
	return access.RolePolicy{Name: name, Grants: grants}
}

func policyDocument(roles ...access.RolePolicy) access.Policy {
	return access.Policy{Version: access.PolicyVersion, Roles: roles}
}

func TestPolicyYAMLValidationRoundTripAndBounds(t *testing.T) {
	valid := `version: 1
roles:
  - name: IDENTITY_ANALYST
    grants:
      - accessTag: identity
        permissions:
          - case:write
          - alert:read
          - case:read
`
	parsed, err := access.ParsePolicyYAML([]byte(valid))
	if err != nil {
		t.Fatalf("ParsePolicyYAML(valid): %v", err)
	}
	if parsed.Version != 1 || len(parsed.Roles) != 1 || parsed.Roles[0].Name != "IDENTITY_ANALYST" {
		t.Fatalf("parsed policy = %+v, want version 1 with IDENTITY_ANALYST", parsed)
	}
	if want := []access.Action{access.ActionAlertRead, access.ActionCaseRead, access.ActionCaseWrite}; !slices.Equal(parsed.Roles[0].Grants[0].Permissions, want) {
		t.Errorf("canonical permissions = %v, want %v", parsed.Roles[0].Grants[0].Permissions, want)
	}

	formatted, err := access.FormatPolicyYAML(parsed)
	if err != nil {
		t.Fatalf("FormatPolicyYAML(parsed): %v", err)
	}
	roundTrip, err := access.ParsePolicyYAML(formatted)
	if err != nil {
		t.Fatalf("ParsePolicyYAML(round trip): %v", err)
	}
	if !policiesEqual(parsed, roundTrip) {
		t.Errorf("YAML round trip = %+v, want %+v\n%s", roundTrip, parsed, formatted)
	}
	if strings.Contains(string(formatted), "@example.com") || strings.Contains(string(formatted), "user_") {
		t.Errorf("exported YAML contains identity data:\n%s", formatted)
	}

	invalid := []struct {
		name string
		raw  string
		want error
	}{
		{"malformed YAML", "version: [", access.ErrInvalidPolicyYAML},
		{"empty document", "", access.ErrInvalidPolicyYAML},
		{"unknown field", "version: 1\nroles: []\naccounts: []\n", access.ErrInvalidPolicyYAML},
		{"duplicate map key", "version: 1\nversion: 1\nroles: []\n", access.ErrInvalidPolicyYAML},
		{"multiple documents", "version: 1\nroles: []\n---\nversion: 1\nroles: []\n", access.ErrInvalidPolicyYAML},
		{"missing version", "roles: []\n", access.ErrInvalidPolicy},
		{"unsupported version", "version: 2\nroles: []\n", access.ErrUnsupportedPolicyVersion},
		{"missing roles", "version: 1\n", access.ErrInvalidPolicy},
		{"missing role name", "version: 1\nroles:\n  - grants: []\n", access.ErrInvalidPolicy},
		{"lowercase role name", "version: 1\nroles:\n  - name: identity_reader\n    grants: []\n", access.ErrInvalidPolicy},
		{"duplicate role", "version: 1\nroles:\n  - name: DUP\n    grants: []\n  - name: DUP\n    grants: []\n", access.ErrInvalidPolicy},
		{"invalid access tag", "version: 1\nroles:\n  - name: READER\n    grants:\n      - accessTag: Identity\n        permissions: [case:read]\n", access.ErrInvalidTag},
		{"unknown permission", "version: 1\nroles:\n  - name: READER\n    grants:\n      - accessTag: identity\n        permissions: [case:export]\n", access.ErrInvalidAction},
		{"global permission in grant", "version: 1\nroles:\n  - name: READER\n    grants:\n      - accessTag: identity\n        permissions: [user:read]\n", access.ErrInvalidAction},
		{"empty permissions", "version: 1\nroles:\n  - name: READER\n    grants:\n      - accessTag: identity\n        permissions: []\n", access.ErrInvalidPolicy},
		{"duplicate grant", "version: 1\nroles:\n  - name: READER\n    grants:\n      - accessTag: identity\n        permissions: [case:read, case:read]\n", access.ErrInvalidPolicy},
		{"oversized YAML", "version: 1\nroles: []\n#" + strings.Repeat("a", access.MaxPolicyYAMLBytes) + "\n", access.ErrPolicyTooLarge},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			_, err := access.ParsePolicyYAML([]byte(test.raw))
			if !errors.Is(err, test.want) {
				t.Errorf("ParsePolicyYAML error = %v, want %v", err, test.want)
			}
		})
	}

	manyRoles := make([]access.RolePolicy, access.MaxPolicyRoles+1)
	for index := range manyRoles {
		manyRoles[index] = policyRole(fmt.Sprintf("ROLE_%d", index))
	}
	if _, err := access.NormalizePolicy(policyDocument(manyRoles...)); !errors.Is(err, access.ErrInvalidPolicy) {
		t.Errorf("too many roles error = %v, want ErrInvalidPolicy", err)
	}

	var manyGrants []access.TagGrants
	for index := 0; index <= access.MaxPolicyGrants; index++ {
		manyGrants = append(manyGrants, tagGrants(fmt.Sprintf("tag%d", index), access.ActionCaseRead))
	}
	if _, err := access.NormalizePolicy(policyDocument(policyRole("MANY", manyGrants...))); !errors.Is(err, access.ErrInvalidPolicy) {
		t.Errorf("too many grants error = %v, want ErrInvalidPolicy", err)
	}

	large := oversizedPolicyDocument()
	if _, err := access.NormalizePolicy(large); !errors.Is(err, access.ErrPolicyTooLarge) {
		t.Errorf("NormalizePolicy(large) error = %v, want ErrPolicyTooLarge", err)
	}
	if _, err := access.FormatPolicyYAML(large); !errors.Is(err, access.ErrPolicyTooLarge) {
		t.Errorf("FormatPolicyYAML(large) error = %v, want ErrPolicyTooLarge", err)
	}
}

func oversizedPolicyDocument() access.Policy {
	roles := make([]access.RolePolicy, 0, 100)
	for roleIndex := 0; roleIndex < 100; roleIndex++ {
		grants := make([]access.TagGrants, 0, 10)
		for grantIndex := 0; grantIndex < 10; grantIndex++ {
			grants = append(grants, tagGrants(
				fmt.Sprintf("tag%02d_%02d", roleIndex, grantIndex),
				access.ActionCaseRead,
			))
		}
		roleName := fmt.Sprintf("ROLE%c%c", 'A'+roleIndex/26, 'A'+roleIndex%26)
		roles = append(roles, policyRole(roleName, grants...))
	}
	return policyDocument(roles...)
}

func TestPolicyWriterRejectsUnexportablePolicyBeforePersisting(t *testing.T) {
	database := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, database, "oversized-admin@example.com", "ADMIN")
	large := oversizedPolicyDocument()

	if _, err := access.PreviewPolicyChange(ctx, database, 1, large); !errors.Is(err, access.ErrPolicyTooLarge) {
		t.Errorf("PreviewPolicyChange(oversized) = %v, want ErrPolicyTooLarge", err)
	}
	actor := access.PolicyActor{UserID: adminID}
	if _, err := access.ApplyPolicy(ctx, database, actor, 1, "unused-fingerprint", large); !errors.Is(err, access.ErrPolicyTooLarge) {
		t.Errorf("ApplyPolicy(oversized) = %v, want ErrPolicyTooLarge", err)
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 1)
	if count := countRows(t, database, "roles", "policy_managed"); count != 0 {
		t.Errorf("oversized policy persisted %d policy-managed roles, want 0", count)
	}
}

func TestPolicyWriterPreviewDiffImpactStaleAndRollback(t *testing.T) {
	database := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, database, "policy-admin@example.com", "ADMIN")
	readerID := insertUser(t, database, "policy-reader@example.com")

	proposed := policyDocument(policyRole("IDENTITY_READER",
		tagGrants("identity", access.ActionCaseRead, access.ActionAlertRead),
	))
	preview, err := access.PreviewPolicyChange(ctx, database, 1, proposed)
	if err != nil {
		t.Fatalf("PreviewPolicyChange: %v", err)
	}
	if preview.Stale {
		t.Error("preview at the current revision is stale")
	}
	if !slices.Equal(preview.Diff.AddedRoles, []string{"IDENTITY_READER"}) ||
		len(preview.Diff.RemovedRoles) != 0 || len(preview.Diff.AddedGrants) != 2 ||
		len(preview.Diff.RemovedGrants) != 0 {
		t.Errorf("first preview diff = %+v, want added role and two grants", preview.Diff)
	}
	if len(preview.AffectedAccounts) != 0 {
		t.Errorf("first preview affected = %+v, want none before assignment", preview.AffectedAccounts)
	}
	if preview.Fingerprint == "" {
		t.Fatal("preview returned empty fingerprint")
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 1)

	const sessionID = "0190f8dc-6f43-7f0a-8b2f-9c8c0a2d3e01"
	actor := access.PolicyActor{
		UserID: adminID, SessionID: sessionID, RequestID: "policy-request-1",
		SourceIP: net.ParseIP("192.0.2.44"),
	}
	if _, err := access.ApplyPolicy(ctx, database, actor, 1, "stale-fingerprint", proposed); !errors.Is(err, access.ErrPreviewStale) {
		t.Errorf("ApplyPolicy with wrong fingerprint = %v, want ErrPreviewStale", err)
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 1)
	state, err := access.ApplyPolicy(ctx, database, actor, 1, preview.Fingerprint, proposed)
	if err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}
	if state.State != access.PolicyStatePreview || state.Revision != 2 ||
		state.UpdatedBy == nil || *state.UpdatedBy != adminID {
		t.Errorf("applied state = %+v, want PREVIEW revision 2 by %s", state, adminID)
	}

	var roleDescription string
	if err := database.Raw(
		"SELECT description FROM roles WHERE name = 'IDENTITY_READER'",
	).Scan(&roleDescription).Error; err != nil || roleDescription == "" {
		t.Errorf("custom role description = %q, err %v; want non-empty role row", roleDescription, err)
	}
	assertRolePermissions(t, database, "IDENTITY_READER", []string{"alert:read", "case:read"})
	assertRoleGrants(t, ctx, database, "IDENTITY_READER", []access.Grant{
		{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionAlertRead},
		{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionCaseRead},
	})

	events, _, err := audit.List(ctx, database, audit.Filter{
		EventName: "simple_siem.access.policy_changed",
	}, 1, 20)
	if err != nil {
		t.Fatalf("list policy audit events: %v", err)
	}
	if len(events) != 1 || events[0].Action != "apply_policy" ||
		events[0].ActorID == nil || *events[0].ActorID != adminID ||
		events[0].ActorSessionID == nil || *events[0].ActorSessionID != sessionID ||
		events[0].RequestID != "policy-request-1" {
		t.Errorf("policy audit events = %+v, want one apply_policy with actor/session/request", events)
	}

	exportedPolicy, exportedYAML, err := access.ExportPolicyYAML(ctx, database)
	if err != nil {
		t.Fatalf("ExportPolicyYAML: %v", err)
	}
	if strings.Contains(exportedYAML, "policy-reader@example.com") ||
		strings.Contains(exportedYAML, "policy-admin@example.com") ||
		strings.Contains(exportedYAML, adminID) || strings.Contains(exportedYAML, readerID) {
		t.Errorf("exported YAML leaked identities:\n%s", exportedYAML)
	}
	if !policiesEqual(exportedPolicy, policyDocument(policyRole("IDENTITY_READER",
		tagGrants("identity", access.ActionAlertRead, access.ActionCaseRead),
	))) {
		t.Errorf("exported policy = %+v, want custom role and grants", exportedPolicy)
	}
	parsedExport, err := access.ParsePolicyYAML([]byte(exportedYAML))
	if err != nil {
		t.Fatalf("ParsePolicyYAML(export): %v", err)
	}
	unchangedPreview, err := access.PreviewPolicyChange(ctx, database, 2, parsedExport)
	if err != nil {
		t.Fatalf("PreviewPolicyChange(export): %v", err)
	}
	if !unchangedPreview.Diff.IsEmpty() || unchangedPreview.Stale {
		t.Errorf("round-trip preview = %+v, want unchanged and fresh", unchangedPreview)
	}
	if _, err := access.ApplyPolicy(ctx, database, actor, 2, unchangedPreview.Fingerprint, parsedExport); !errors.Is(err, access.ErrPolicyUnchanged) {
		t.Errorf("ApplyPolicy(unchanged) = %v, want ErrPolicyUnchanged", err)
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 2)

	if err := database.Exec(
		"INSERT INTO user_roles (user_id, role_name) VALUES (?, 'IDENTITY_READER')", readerID,
	).Error; err != nil {
		t.Fatalf("assign custom role: %v", err)
	}
	update := policyDocument(
		policyRole("IDENTITY_READER", tagGrants("identity", access.ActionCaseRead, access.ActionCaseWrite)),
		policyRole("HR_READER", tagGrants("hr", access.ActionCaseRead)),
	)
	updatePreview, err := access.PreviewPolicyChange(ctx, database, 2, update)
	if err != nil {
		t.Fatalf("PreviewPolicyChange(update): %v", err)
	}
	if updatePreview.Stale {
		t.Error("update preview is stale at revision 2")
	}
	if !slices.Equal(updatePreview.Diff.AddedRoles, []string{"HR_READER"}) ||
		!slices.Equal(updatePreview.Diff.AddedGrants, []access.Grant{
			{Role: "HR_READER", AccessTag: "hr", Permission: access.ActionCaseRead},
			{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionCaseWrite},
		}) ||
		!slices.Equal(updatePreview.Diff.RemovedGrants, []access.Grant{
			{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionAlertRead},
		}) {
		t.Errorf("update preview diff = %+v", updatePreview.Diff)
	}
	if len(updatePreview.AffectedAccounts) != 1 {
		t.Fatalf("update preview affected accounts = %+v, want reader", updatePreview.AffectedAccounts)
	}
	impact := updatePreview.AffectedAccounts[0]
	if impact.UserID != readerID || impact.DisplayName != "Test policy-reader@example.com" ||
		!slices.Equal(impact.Roles, []string{"IDENTITY_READER"}) ||
		!slices.Equal(impact.AddedGrants, []access.Grant{
			{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionCaseWrite},
		}) ||
		!slices.Equal(impact.RemovedGrants, []access.Grant{
			{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionAlertRead},
		}) {
		t.Errorf("affected account impact = %+v", impact)
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 2)
	assertRolePermissions(t, database, "IDENTITY_READER", []string{"alert:read", "case:read"})
	if countRows(t, database, "roles", "name = 'HR_READER'") != 0 {
		t.Error("preview created HR_READER before apply")
	}

	// A role assignment landing after preview changes the bound impact.
	otherReader := insertUser(t, database, "policy-other-reader@example.com")
	if err := database.Exec(
		"INSERT INTO user_roles (user_id, role_name) VALUES (?, 'IDENTITY_READER')", otherReader,
	).Error; err != nil {
		t.Fatalf("assign second custom role: %v", err)
	}
	if _, err := access.ApplyPolicy(ctx, database, actor, 2, updatePreview.Fingerprint, update); !errors.Is(err, access.ErrPreviewStale) {
		t.Errorf("ApplyPolicy after role assignment = %v, want ErrPreviewStale", err)
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 2)
	if countRows(t, database, "roles", "name = 'HR_READER'") != 0 {
		t.Error("stale apply created HR_READER")
	}

	// A stale expected revision is reported in preview and rejected on apply.
	stalePreview, err := access.PreviewPolicyChange(ctx, database, 1, update)
	if err != nil {
		t.Fatalf("PreviewPolicyChange(stale): %v", err)
	}
	if !stalePreview.Stale || stalePreview.State.Revision != 2 {
		t.Errorf("stale preview = %+v, want stale against revision 2", stalePreview)
	}
	if _, err := access.ApplyPolicy(ctx, database, actor, 1, stalePreview.Fingerprint, update); !errors.Is(err, access.ErrRevisionConflict) {
		t.Errorf("ApplyPolicy(stale revision) = %v, want ErrRevisionConflict", err)
	}

	freshPreview, err := access.PreviewPolicyChange(ctx, database, 2, update)
	if err != nil {
		t.Fatalf("PreviewPolicyChange(fresh): %v", err)
	}
	if freshPreview.Fingerprint == updatePreview.Fingerprint {
		t.Error("preview fingerprint did not change after affected accounts changed")
	}
	updatedState, err := access.ApplyPolicy(ctx, database, actor, 2, freshPreview.Fingerprint, update)
	if err != nil {
		t.Fatalf("ApplyPolicy(update): %v", err)
	}
	if updatedState.Revision != 3 {
		t.Errorf("revision after update = %d, want 3", updatedState.Revision)
	}
	assertRolePermissions(t, database, "IDENTITY_READER", []string{"case:read", "case:write"})
	assertRolePermissions(t, database, "HR_READER", []string{"case:read"})
	assertRoleGrants(t, ctx, database, "IDENTITY_READER", []access.Grant{
		{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionCaseRead},
		{Role: "IDENTITY_READER", AccessTag: "identity", Permission: access.ActionCaseWrite},
	})
	assertRoleGrants(t, ctx, database, "HR_READER", []access.Grant{
		{Role: "HR_READER", AccessTag: "hr", Permission: access.ActionCaseRead},
	})

	// Removing an assigned custom role fails closed without writing.
	removeAssigned := policyDocument(policyRole("HR_READER", tagGrants("hr", access.ActionCaseRead)))
	if _, err := access.PreviewPolicyChange(ctx, database, 3, removeAssigned); !errors.Is(err, access.ErrRoleInUse) {
		t.Errorf("PreviewPolicyChange(remove assigned role) = %v, want ErrRoleInUse", err)
	}
	if _, err := access.ApplyPolicy(ctx, database, actor, 3, freshPreview.Fingerprint, removeAssigned); !errors.Is(err, access.ErrRoleInUse) {
		t.Errorf("ApplyPolicy(remove assigned role) = %v, want ErrRoleInUse", err)
	}
	if countRows(t, database, "roles", "name = 'IDENTITY_READER'") != 1 {
		t.Error("assigned role was removed")
	}

	// An unassigned custom role can be deleted with its permissions.
	removeUnused := policyDocument(policyRole("IDENTITY_READER",
		tagGrants("identity", access.ActionCaseRead, access.ActionCaseWrite),
	))
	removePreview, err := access.PreviewPolicyChange(ctx, database, 3, removeUnused)
	if err != nil {
		t.Fatalf("PreviewPolicyChange(remove unused): %v", err)
	}
	if !slices.Equal(removePreview.Diff.RemovedRoles, []string{"HR_READER"}) ||
		len(removePreview.Diff.RemovedGrants) != 1 {
		t.Errorf("remove preview diff = %+v, want HR_READER removed", removePreview.Diff)
	}
	if _, err := access.ApplyPolicy(ctx, database, actor, 3, removePreview.Fingerprint, removeUnused); err != nil {
		t.Fatalf("ApplyPolicy(remove unused): %v", err)
	}
	if countRows(t, database, "roles", "name = 'HR_READER'") != 0 {
		t.Error("unused custom role still exists after removal")
	}
	assertRolePermissions(t, database, "HR_READER", []string{})

	// Built-in ceilings are enforced without touching the stored policy.
	ceiling := policyDocument(policyRole("READ_ONLY", tagGrants("identity", access.ActionCaseWrite)))
	if _, err := access.PreviewPolicyChange(ctx, database, 4, ceiling); !errors.Is(err, access.ErrGrantExceedsCeiling) {
		t.Errorf("PreviewPolicyChange(ceiling) = %v, want ErrGrantExceedsCeiling", err)
	}
	if _, err := access.ApplyPolicy(ctx, database, actor, 4, removePreview.Fingerprint, ceiling); !errors.Is(err, access.ErrGrantExceedsCeiling) {
		t.Errorf("ApplyPolicy(ceiling) = %v, want ErrGrantExceedsCeiling", err)
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 4)

	// Audit failure rolls the whole write back, including a new custom role.
	rollbackProposal := policyDocument(
		policyRole("IDENTITY_READER", tagGrants("identity", access.ActionCaseRead, access.ActionCaseWrite)),
		policyRole("AUDIT_FAIL_ROLE", tagGrants("hr", access.ActionCaseRead)),
	)
	rollbackPreview, err := access.PreviewPolicyChange(ctx, database, 4, rollbackProposal)
	if err != nil {
		t.Fatalf("PreviewPolicyChange(rollback): %v", err)
	}
	installPolicyAuditFailure(t, database)
	if _, err := access.ApplyPolicy(ctx, database, actor, 4, rollbackPreview.Fingerprint, rollbackProposal); !errors.Is(err, access.ErrPolicyAuditUnavailable) {
		t.Errorf("ApplyPolicy with failing audit = %v, want ErrPolicyAuditUnavailable", err)
	}
	assertPolicyState(t, ctx, database, access.PolicyStatePreview, 4)
	if countRows(t, database, "roles", "name = 'AUDIT_FAIL_ROLE'") != 0 {
		t.Error("audit failure left AUDIT_FAIL_ROLE behind")
	}
	if countRows(t, database, "role_permissions", "role_name = 'AUDIT_FAIL_ROLE'") != 0 {
		t.Error("audit failure left custom role permissions behind")
	}

	// Removing the last built-in grant from a role leaves its seeded global
	// permissions intact.
	assertBuiltinPermissionsUnchanged(t, database)
}

func TestApplyPolicyLocksMutatedRoleTablesForWrite(t *testing.T) {
	database := databasetest.New(t)
	ctx := context.Background()
	adminID := insertUser(t, database, "lock-policy-admin@example.com", "ADMIN")
	proposed := policyDocument(policyRole("LOCKED_ROLE", tagGrants("identity", access.ActionCaseRead)))
	preview, err := access.PreviewPolicyChange(ctx, database, 1, proposed)
	if err != nil {
		t.Fatalf("PreviewPolicyChange: %v", err)
	}

	pending := database.Begin()
	if pending.Error != nil {
		t.Fatalf("begin lock holder: %v", pending.Error)
	}
	rolledBack := false
	rollback := func() {
		if rolledBack {
			return
		}
		rolledBack = true
		if err := pending.Rollback().Error; err != nil {
			t.Errorf("rollback lock holder: %v", err)
		}
	}
	defer rollback()
	if err := pending.Exec("LOCK TABLE roles IN SHARE MODE").Error; err != nil {
		t.Fatalf("lock roles share: %v", err)
	}

	applied := make(chan error, 1)
	go func() {
		_, err := access.ApplyPolicy(
			ctx, database, access.PolicyActor{UserID: adminID}, 1, preview.Fingerprint, proposed,
		)
		applied <- err
	}()

	var waitingMode string
	deadline := time.Now().Add(10 * time.Second)
	for waitingMode == "" {
		if err := database.Raw(`
			SELECT pg_locks.mode
			FROM pg_locks
			JOIN pg_class ON pg_class.oid = pg_locks.relation
			WHERE pg_class.relname = 'roles'
			  AND pg_locks.database = (SELECT oid FROM pg_database WHERE datname = current_database())
			  AND NOT pg_locks.granted
			LIMIT 1`).Scan(&waitingMode).Error; err != nil {
			t.Fatalf("read waiting role lock: %v", err)
		}
		if waitingMode == "" {
			if time.Now().After(deadline) {
				rollback()
				err := <-applied
				t.Fatalf("ApplyPolicy did not wait for the concurrent role share lock (returned %v)", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	var waitingPID int
	if err := database.Raw(`
		SELECT pg_locks.pid
		FROM pg_locks
		JOIN pg_class ON pg_class.oid = pg_locks.relation
		WHERE pg_class.relname = 'roles'
		  AND pg_locks.database = (SELECT oid FROM pg_database WHERE datname = current_database())
		  AND NOT pg_locks.granted
		LIMIT 1`).Scan(&waitingPID).Error; err != nil {
		t.Fatalf("read waiting role lock pid: %v", err)
	}
	var usersModes []string
	if err := database.Raw(`
		SELECT DISTINCT pg_locks.mode
		FROM pg_locks
		JOIN pg_class ON pg_class.oid = pg_locks.relation
		WHERE pg_locks.pid = ? AND pg_class.relname = 'users' AND pg_locks.granted
		  AND pg_locks.database = (SELECT oid FROM pg_database WHERE datname = current_database())
		ORDER BY pg_locks.mode`, waitingPID).Scan(&usersModes).Error; err != nil {
		t.Fatalf("read policy users lock modes: %v", err)
	}
	if waitingMode != "ShareRowExclusiveLock" {
		t.Errorf("ApplyPolicy role table lock request = %s, want ShareRowExclusiveLock", waitingMode)
	}
	if !slices.Contains(usersModes, "ShareLock") || slices.Contains(usersModes, "ShareRowExclusiveLock") {
		t.Errorf("ApplyPolicy users lock modes = %v, want ShareLock without ShareRowExclusiveLock", usersModes)
	}

	rollback()
	select {
	case err := <-applied:
		if err != nil {
			t.Errorf("ApplyPolicy after releasing lock holder: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ApplyPolicy did not finish after releasing lock holder")
	}
}

func policiesEqual(left, right access.Policy) bool {
	leftJSON, _ := json.Marshal(left)
	rightJSON, _ := json.Marshal(right)
	return string(leftJSON) == string(rightJSON)
}

func assertPolicyState(t *testing.T, ctx context.Context, database *gorm.DB, wantState string, wantRevision int64) {
	t.Helper()
	state, err := access.CurrentPolicy(ctx, database)
	if err != nil {
		t.Fatalf("CurrentPolicy: %v", err)
	}
	if state.State != wantState || state.Revision != wantRevision {
		t.Errorf("policy state = %+v, want %s revision %d", state, wantState, wantRevision)
	}
}

func assertRolePermissions(t *testing.T, database *gorm.DB, role string, want []string) {
	t.Helper()
	var permissions []string
	if err := database.Raw(
		"SELECT permission FROM role_permissions WHERE role_name = ? ORDER BY permission", role,
	).Scan(&permissions).Error; err != nil {
		t.Fatalf("read role permissions %s: %v", role, err)
	}
	if permissions == nil {
		permissions = []string{}
	}
	if !slices.Equal(permissions, want) {
		t.Errorf("%s role permissions = %v, want %v", role, permissions, want)
	}
}

func assertRoleGrants(t *testing.T, ctx context.Context, database *gorm.DB, role string, want []access.Grant) {
	t.Helper()
	grants, err := access.ListGrants(ctx, database)
	if err != nil {
		t.Fatalf("ListGrants: %v", err)
	}
	filtered := make([]access.Grant, 0, len(want))
	for _, grant := range grants {
		if grant.Role == role {
			filtered = append(filtered, grant)
		}
	}
	if !slices.Equal(filtered, want) {
		t.Errorf("%s grants = %+v, want %+v", role, filtered, want)
	}
}

func countRows(t *testing.T, database *gorm.DB, table, condition string) int64 {
	t.Helper()
	var count int64
	query := "SELECT count(*) FROM " + table + " WHERE " + condition
	if err := database.Raw(query).Scan(&count).Error; err != nil {
		t.Fatalf("count %s: %v", query, err)
	}
	return count
}

func installPolicyAuditFailure(t *testing.T, database *gorm.DB) {
	t.Helper()
	if err := database.Exec(`
		CREATE FUNCTION fail_policy_audit() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = 'simple_siem.access.policy_changed' THEN
				RAISE EXCEPTION 'policy audit unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create audit failure function: %v", err)
	}
	if err := database.Exec(`
		CREATE TRIGGER fail_policy_audit_trigger BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_policy_audit()`).Error; err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}
}

func assertBuiltinPermissionsUnchanged(t *testing.T, database *gorm.DB) {
	t.Helper()
	for _, test := range []struct {
		role       string
		permission string
	}{
		{"ADMIN", "user:read"},
		{"ANALYST", "case:write"},
		{"READ_ONLY", "case:read"},
		{"GLOBAL_AUDITOR", "audit:read"},
	} {
		if countRows(t, database, "role_permissions",
			fmt.Sprintf("role_name = '%s' AND permission = '%s'", test.role, test.permission)) != 1 {
			t.Errorf("built-in %s lost seeded permission %s", test.role, test.permission)
		}
	}
}

package access_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

type actionRequirement struct {
	action access.Action
	perms  []access.Action
}

type alertSeed struct {
	DetectionID      string
	DetectionVersion string
	Classification   string
	Tags             []string
	Legacy           bool
}

type storedRequirement struct {
	Classification string
	Tags           []string
}

func TestValidTagAndNormalizeTags(t *testing.T) {
	valid := []string{
		"identity",
		"hr",
		"general",
		"a",
		"team_1",
		"a-b",
		strings.Repeat("a", access.MaxTagLength),
	}
	for _, tag := range valid {
		if !access.ValidTag(tag) {
			t.Errorf("ValidTag(%q) = false, want true", tag)
		}
	}

	invalid := []string{
		"",
		"Identity",
		" identity",
		"identity ",
		"1identity",
		"identity.hr",
		"identity/hr",
		"identité",
		"-identity",
		"_identity",
		"identity,hr",
		strings.Repeat("a", access.MaxTagLength+1),
	}
	for _, tag := range invalid {
		if access.ValidTag(tag) {
			t.Errorf("ValidTag(%q) = true, want false", tag)
		}
	}

	normalized, err := access.NormalizeTags([]string{"identity", "hr", "general"})
	if err != nil {
		t.Fatalf("NormalizeTags(valid) error = %v", err)
	}
	if want := []string{"general", "hr", "identity"}; !slices.Equal(normalized, want) {
		t.Errorf("NormalizeTags() = %v, want %v", normalized, want)
	}
	empty, err := access.NormalizeTags(nil)
	if err != nil {
		t.Fatalf("NormalizeTags(nil) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("NormalizeTags(nil) = %v, want empty", empty)
	}
	if _, err := access.NormalizeTags([]string{"identity", "identity"}); !errors.Is(err, access.ErrInvalidTag) {
		t.Errorf("NormalizeTags(duplicate) error = %v, want ErrInvalidTag", err)
	}
	if _, err := access.NormalizeTags([]string{"identity", "Identity"}); !errors.Is(err, access.ErrInvalidTag) {
		t.Errorf("NormalizeTags(invalid) error = %v, want ErrInvalidTag", err)
	}

	snapshot, err := access.SnapshotFromTags([]string{"identity", "hr"})
	if err != nil {
		t.Fatalf("SnapshotFromTags(valid) error = %v", err)
	}
	if snapshot.Classification != access.ClassificationClassified {
		t.Errorf("classified snapshot = %q, want CLASSIFIED", snapshot.Classification)
	}
	if want := []string{"hr", "identity"}; !slices.Equal(snapshot.Tags, want) {
		t.Errorf("classified snapshot tags = %v, want %v", snapshot.Tags, want)
	}
	for _, tags := range [][]string{nil, {}} {
		snapshot, err := access.SnapshotFromTags(tags)
		if err != nil {
			t.Fatalf("SnapshotFromTags(%v) error = %v", tags, err)
		}
		if snapshot.Classification != access.ClassificationUnclassified || len(snapshot.Tags) != 0 {
			t.Errorf("SnapshotFromTags(%v) = %+v, want UNCLASSIFIED with no tags", tags, snapshot)
		}
	}
	if _, err := access.SnapshotFromTags([]string{"Identity"}); !errors.Is(err, access.ErrInvalidTag) {
		t.Errorf("SnapshotFromTags(invalid) error = %v, want ErrInvalidTag", err)
	}
}

func TestMergeSnapshotsIsRestrictive(t *testing.T) {
	classifiedIdentity := access.Snapshot{
		Classification: access.ClassificationClassified,
		Tags:           []string{"identity"},
	}
	classifiedHr := access.Snapshot{
		Classification: access.ClassificationClassified,
		Tags:           []string{"hr"},
	}
	unclassified := access.Snapshot{Classification: access.ClassificationUnclassified}
	invalid := access.Snapshot{Classification: access.ClassificationInvalid, Tags: []string{"identity"}}

	tests := []struct {
		name     string
		existing access.Snapshot
		incoming access.Snapshot
		want     access.Snapshot
	}{
		{
			name:     "adds a tag",
			existing: classifiedIdentity,
			incoming: classifiedHr,
			want:     access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"hr", "identity"}},
		},
		{
			name:     "keeps existing tag on subset",
			existing: classifiedIdentity,
			incoming: classifiedIdentity,
			want:     classifiedIdentity,
		},
		{
			name:     "an unclassified retrigger restricts",
			existing: classifiedIdentity,
			incoming: unclassified,
			want:     access.Snapshot{Classification: access.ClassificationUnclassified, Tags: []string{"identity"}},
		},
		{
			name:     "cannot clear unresolved with a classified retrigger",
			existing: access.Snapshot{Classification: access.ClassificationUnclassified, Tags: []string{"identity"}},
			incoming: classifiedHr,
			want:     access.Snapshot{Classification: access.ClassificationUnclassified, Tags: []string{"hr", "identity"}},
		},
		{
			name:     "invalid stays invalid",
			existing: invalid,
			incoming: classifiedHr,
			want:     access.Snapshot{Classification: access.ClassificationInvalid, Tags: []string{"hr", "identity"}},
		},
		{
			name:     "unknown stays invalid",
			existing: access.Snapshot{Classification: access.Classification("BOGUS"), Tags: []string{"identity"}},
			incoming: classifiedHr,
			want:     access.Snapshot{Classification: access.ClassificationInvalid, Tags: []string{"hr", "identity"}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := access.MergeSnapshots(test.existing, test.incoming)
			if got.Classification != test.want.Classification || !slices.Equal(got.Tags, test.want.Tags) {
				t.Errorf("MergeSnapshots() = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestBuiltinCeilingsAndCustomRoles(t *testing.T) {
	db := databasetest.New(t)

	for _, forbidden := range []struct {
		role       string
		permission access.Action
	}{
		{"READ_ONLY", access.ActionCaseWrite},
		{"READ_ONLY", access.ActionCaseClose},
		{"READ_ONLY", access.ActionCaseMerge},
		{"SECURITY_ENGINEER", access.ActionCaseWrite},
		{"SECURITY_ENGINEER", access.ActionCaseClose},
		{"SECURITY_ENGINEER", access.ActionCaseMerge},
	} {
		t.Run(string(forbidden.permission)+" on "+forbidden.role, func(t *testing.T) {
			err := db.Exec(
				"INSERT INTO access_grants (role_name, access_tag, permission) VALUES (?, 'identity', ?)",
				forbidden.role, string(forbidden.permission),
			).Error
			if err == nil {
				t.Fatalf("grant %s to built-in role %s succeeded, want ceiling rejection", forbidden.permission, forbidden.role)
			}
			if !strings.Contains(err.Error(), "exceeds") {
				t.Errorf("grant error = %v, want built-in ceiling error", err)
			}
		})
	}

	insertGrant(t, db, "ANALYST", "identity",
		access.ActionAlertRead, access.ActionCaseRead, access.ActionCaseWrite,
		access.ActionCaseClose, access.ActionCaseMerge)
	insertGrant(t, db, "READ_ONLY", "identity", access.ActionAlertRead, access.ActionCaseRead)
	insertGrant(t, db, "ADMIN", "identity",
		access.ActionAlertRead, access.ActionCaseRead, access.ActionCaseWrite,
		access.ActionCaseClose, access.ActionCaseMerge)

	requirement := access.Snapshot{
		Classification: access.ClassificationClassified,
		Tags:           []string{"identity"},
	}
	readOnlyUser := insertUser(t, db, "readonly@example.com", "READ_ONLY")
	allow := func(userID string, action access.Action) bool {
		t.Helper()
		allowed, err := access.Allows(context.Background(), db, userID, requirement, action)
		if err != nil {
			t.Fatalf("Allows(%s): %v", action, err)
		}
		return allowed
	}
	if !allow(readOnlyUser, access.ActionCaseRead) || !allow(readOnlyUser, access.ActionAlertRead) {
		t.Error("READ_ONLY with explicit read grants was denied read")
	}
	if allow(readOnlyUser, access.ActionCaseWrite) {
		t.Error("READ_ONLY was allowed case:write without a grant")
	}

	adminUser := insertUser(t, db, "admin-policy@example.com", "ADMIN")
	hrRequirement := access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"hr"}}
	if allowed, err := access.Allows(context.Background(), db, adminUser, hrRequirement, access.ActionCaseRead); err != nil || allowed {
		t.Errorf("ADMIN without hr grant = %v, %v; want false, nil", allowed, err)
	}
	insertGrant(t, db, "ADMIN", "hr", access.ActionCaseRead)
	if allowed, err := access.Allows(context.Background(), db, adminUser, hrRequirement, access.ActionCaseRead); err != nil || !allowed {
		t.Errorf("ADMIN with explicit hr grant = %v, %v; want true, nil", allowed, err)
	}

	const customRole = "CUSTOM_WRITER"
	insertRole(t, db, customRole)
	insertGrant(t, db, customRole, "identity", access.ActionCaseWrite)
	customUser := insertUser(t, db, "custom@example.com", customRole)
	if allow(customUser, access.ActionCaseWrite) {
		t.Error("custom role with case:write but no case:read was allowed to write")
	}
	insertGrant(t, db, customRole, "identity", access.ActionCaseRead)
	if !allow(customUser, access.ActionCaseWrite) {
		t.Error("custom role with case:read and case:write was denied write")
	}

	analystUser := insertUser(t, db, "analyst-ceiling@example.com", "ANALYST")
	if !allow(analystUser, access.ActionCaseWrite) {
		t.Fatal("ANALYST with explicit read and write grants was denied write")
	}
	if err := db.Exec(
		"DELETE FROM role_permissions WHERE role_name = 'ANALYST' AND permission = 'case:write'",
	).Error; err != nil {
		t.Fatalf("remove ANALYST write ceiling: %v", err)
	}
	if allow(analystUser, access.ActionCaseWrite) {
		t.Error("ANALYST grant outlived its global permission ceiling")
	}
	if !allow(analystUser, access.ActionCaseRead) {
		t.Error("ANALYST lost read when only its write ceiling was removed")
	}
}

func TestDBEvaluatorRequiresEveryTagForEveryActionAcrossRoles(t *testing.T) {
	db := databasetest.New(t)
	actions := []actionRequirement{
		{access.ActionCaseRead, []access.Action{access.ActionCaseRead}},
		{access.ActionAlertRead, []access.Action{access.ActionAlertRead}},
		{access.ActionCaseWrite, []access.Action{access.ActionCaseRead, access.ActionCaseWrite}},
		{access.ActionCaseClose, []access.Action{access.ActionCaseRead, access.ActionCaseClose}},
		{access.ActionCaseMerge, []access.Action{access.ActionCaseRead, access.ActionCaseMerge}},
	}
	mixed := access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"hr", "identity"}}

	for index, test := range actions {
		t.Run(string(test.action), func(t *testing.T) {
			prefix := "ACTION_" + strings.ToUpper(strings.ReplaceAll(string(test.action), ":", "_"))
			identityRole := prefix + "_IDENTITY"
			hrRole := prefix + "_HR"
			insertRole(t, db, identityRole)
			insertRole(t, db, hrRole)
			insertGrant(t, db, identityRole, "identity", test.perms...)
			insertGrant(t, db, hrRole, "hr", test.perms...)

			user := insertUser(t, db, fmt.Sprintf("action-%d@example.com", index), identityRole)
			allowed := func(snapshot access.Snapshot, action access.Action) bool {
				t.Helper()
				result, err := access.Allows(context.Background(), db, user, snapshot, action)
				if err != nil {
					t.Fatalf("Allows(%s, %v): %v", action, snapshot.Tags, err)
				}
				return result
			}
			identityOnly := access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"identity"}}
			if !allowed(identityOnly, test.action) {
				t.Fatalf("%s on identity was denied", test.action)
			}
			if allowed(mixed, test.action) {
				t.Fatalf("%s on mixed tags was allowed with only identity", test.action)
			}
			hrOnly := access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"hr"}}
			if allowed(hrOnly, test.action) {
				t.Fatalf("%s on hr was allowed with only identity", test.action)
			}

			assignRole(t, db, user, hrRole)
			if !allowed(mixed, test.action) {
				t.Errorf("%s on mixed tags was denied after combining two roles", test.action)
			}
			otherUser := insertUser(t, db, fmt.Sprintf("hr-only-%d@example.com", index), hrRole)
			if allowedFor(t, db, otherUser, mixed, test.action) {
				t.Errorf("%s on mixed tags was allowed with only hr", test.action)
			}
			if allowedFor(t, db, otherUser, hrOnly, test.action) == false {
				t.Errorf("%s on hr was denied for the hr role", test.action)
			}

			if test.action == access.ActionCaseRead || test.action == access.ActionAlertRead {
				return
			}
			actionOnlyRole := prefix + "_ACTION_ONLY"
			readOnlyRole := prefix + "_READ_ONLY"
			insertRole(t, db, actionOnlyRole)
			insertRole(t, db, readOnlyRole)
			insertGrant(t, db, actionOnlyRole, "identity", test.action)
			insertGrant(t, db, readOnlyRole, "identity", access.ActionCaseRead)
			writeUser := insertUser(t, db, fmt.Sprintf("action-only-%d@example.com", index), actionOnlyRole)
			if allowedFor(t, db, writeUser, identityOnly, test.action) {
				t.Errorf("%s was allowed without reading", test.action)
			}
			assignRole(t, db, writeUser, readOnlyRole)
			if !allowedFor(t, db, writeUser, identityOnly, test.action) {
				t.Errorf("%s was denied after a second role supplied case:read", test.action)
			}
		})
	}

	t.Run("fail closed inputs", func(t *testing.T) {
		user := insertUser(t, db, "fail-closed@example.com", "ANALYST")
		qualified := access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"identity"}}
		insertGrant(t, db, "ANALYST", "identity",
			access.ActionAlertRead, access.ActionCaseRead, access.ActionCaseWrite,
			access.ActionCaseClose, access.ActionCaseMerge)
		if allowed, err := access.Allows(context.Background(), db, user, qualified, access.Action("case:export")); err != nil || allowed {
			t.Errorf("unknown action = %v, %v; want false, nil", allowed, err)
		}
		if allowed, err := access.Allows(context.Background(), db, user,
			access.Snapshot{Classification: access.Classification("BOGUS"), Tags: []string{"identity"}},
			access.ActionCaseRead); err != nil || allowed {
			t.Errorf("unknown classification = %v, %v; want false, nil", allowed, err)
		}
		if allowed, err := access.Allows(context.Background(), db, user,
			access.Snapshot{Classification: access.ClassificationUnclassified, Tags: []string{"identity"}},
			access.ActionCaseRead); err != nil || allowed {
			t.Errorf("unclassified requirement = %v, %v; want false, nil", allowed, err)
		}
		if allowed, err := access.Allows(context.Background(), db, user,
			access.Snapshot{Classification: access.ClassificationClassified},
			access.ActionCaseRead); err != nil || allowed {
			t.Errorf("empty classified requirement = %v, %v; want false, nil", allowed, err)
		}
		if allowed, err := access.Allows(context.Background(), db, user,
			access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"Identity"}},
			access.ActionCaseRead); err != nil || allowed {
			t.Errorf("malformed tagged requirement = %v, %v; want false, nil", allowed, err)
		}
		if allowed, err := access.Allows(context.Background(), db, user,
			access.Snapshot{Classification: access.ClassificationClassified, Tags: []string{"legal"}},
			access.ActionCaseRead); err != nil || allowed {
			t.Errorf("unknown tag without grant = %v, %v; want false, nil", allowed, err)
		}
		if allowed, err := access.Allows(context.Background(), db, "00000000-0000-0000-0000-000000000000",
			qualified, access.ActionCaseRead); err != nil || allowed {
			t.Errorf("unknown user = %v, %v; want false, nil", allowed, err)
		}
		disabledUser := insertUser(t, db, "disabled@example.com", "ANALYST")
		if err := db.Exec("UPDATE users SET status = 'DISABLED' WHERE id = ?", disabledUser).Error; err != nil {
			t.Fatalf("disable user: %v", err)
		}
		if allowed, err := access.Allows(context.Background(), db, disabledUser, qualified, access.ActionCaseRead); err != nil || allowed {
			t.Errorf("disabled user = %v, %v; want false, nil", allowed, err)
		}
	})
}

func TestAccessRequirementsViewsAndFailClosed(t *testing.T) {
	db := databasetest.New(t)

	insertRole(t, db, "IDENTITY_READER")
	insertGrant(t, db, "IDENTITY_READER", "identity", access.ActionCaseRead, access.ActionAlertRead)
	insertRole(t, db, "HR_READER")
	insertGrant(t, db, "HR_READER", "hr", access.ActionCaseRead, access.ActionAlertRead)
	insertRole(t, db, "IDENTITY_CLOSER")
	insertGrant(t, db, "IDENTITY_CLOSER", "identity", access.ActionCaseRead, access.ActionCaseClose)
	insertRole(t, db, "HR_CASE_READER")
	insertGrant(t, db, "HR_CASE_READER", "hr", access.ActionCaseRead)
	insertRole(t, db, "ALL_GRANTS")
	for _, tag := range []string{"identity", "hr", "general"} {
		insertGrant(t, db, "ALL_GRANTS", tag,
			access.ActionAlertRead, access.ActionCaseRead, access.ActionCaseWrite,
			access.ActionCaseClose, access.ActionCaseMerge)
	}

	identityUser := insertUser(t, db, "identity-reader@example.com", "IDENTITY_READER")
	bothUser := insertUser(t, db, "both-reader@example.com", "IDENTITY_READER", "HR_READER")
	hrUser := insertUser(t, db, "hr-reader@example.com", "HR_READER")
	closer := insertUser(t, db, "identity-closer@example.com", "IDENTITY_CLOSER", "HR_CASE_READER")
	allUser := insertUser(t, db, "all-grants@example.com", "ALL_GRANTS")

	mixedCase, _ := insertCase(t, db, "det-mixed")
	identityAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-mixed", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"identity"},
	})
	hrAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-mixed", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"hr"},
	})
	linkAlert(t, db, mixedCase, identityAlert)
	linkAlert(t, db, mixedCase, hrAlert)

	mixedRequirement := loadCaseRequirement(t, db, mixedCase)
	if mixedRequirement.Classification != string(access.ClassificationClassified) ||
		!slices.Equal(mixedRequirement.Tags, []string{"hr", "identity"}) {
		t.Fatalf("mixed case requirement = %+v, want CLASSIFIED [hr identity]", mixedRequirement)
	}
	for _, alertID := range []string{identityAlert, hrAlert} {
		requirement := loadAlertRequirement(t, db, alertID)
		if requirement.Classification != string(access.ClassificationClassified) ||
			!slices.Equal(requirement.Tags, []string{"hr", "identity"}) {
			t.Errorf("linked alert %s requirement = %+v, want the containing case union", alertID, requirement)
		}
	}
	assertAllowsCase(t, db, identityUser, mixedRequirement, access.ActionCaseRead, false)
	assertAllowsCase(t, db, hrUser, mixedRequirement, access.ActionCaseRead, false)
	assertAllowsCase(t, db, bothUser, mixedRequirement, access.ActionCaseRead, true)
	assertAllowsCase(t, db, identityUser, mixedRequirement, access.ActionAlertRead, false)
	assertAllowsCase(t, db, bothUser, mixedRequirement, access.ActionAlertRead, true)

	assertAllowsCase(t, db, closer, mixedRequirement, access.ActionCaseRead, true)
	assertAllowsCase(t, db, closer, mixedRequirement, access.ActionCaseClose, false)
	insertGrant(t, db, "HR_CASE_READER", "hr", access.ActionCaseClose)
	assertAllowsCase(t, db, closer, mixedRequirement, access.ActionCaseClose, true)

	unlinkedAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-unlinked", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"identity"},
	})
	unlinkedRequirement := loadAlertRequirement(t, db, unlinkedAlert)
	if unlinkedRequirement.Classification != string(access.ClassificationClassified) ||
		!slices.Equal(unlinkedRequirement.Tags, []string{"identity"}) {
		t.Errorf("unlinked alert requirement = %+v, want its own CLASSIFIED identity", unlinkedRequirement)
	}
	assertAllowsAlert(t, db, identityUser, unlinkedRequirement, access.ActionAlertRead, true)
	assertAllowsAlert(t, db, hrUser, unlinkedRequirement, access.ActionAlertRead, false)

	legacyAlert := insertAlert(t, db, alertSeed{DetectionID: "det-legacy", DetectionVersion: "0.9.0", Legacy: true})
	legacyRequirement := loadAlertRequirement(t, db, legacyAlert)
	if legacyRequirement.Classification != string(access.ClassificationUnclassified) || len(legacyRequirement.Tags) != 0 {
		t.Errorf("legacy alert requirement = %+v, want UNCLASSIFIED with no tags", legacyRequirement)
	}
	assertAllowsAlert(t, db, allUser, legacyRequirement, access.ActionAlertRead, false)

	emptyCase, _ := insertCase(t, db, "det-empty")
	emptyRequirement := loadCaseRequirement(t, db, emptyCase)
	if emptyRequirement.Classification != string(access.ClassificationUnclassified) || len(emptyRequirement.Tags) != 0 {
		t.Errorf("empty case requirement = %+v, want UNCLASSIFIED with no tags", emptyRequirement)
	}
	assertAllowsCase(t, db, allUser, emptyRequirement, access.ActionCaseRead, false)

	unresolvedCase, _ := insertCase(t, db, "det-unresolved")
	classifiedAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-unresolved", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"identity"},
	})
	legacyLinked := insertAlert(t, db, alertSeed{DetectionID: "det-unresolved", DetectionVersion: "1.0.0", Legacy: true})
	linkAlert(t, db, unresolvedCase, classifiedAlert)
	linkAlert(t, db, unresolvedCase, legacyLinked)
	unresolvedRequirement := loadCaseRequirement(t, db, unresolvedCase)
	if unresolvedRequirement.Classification != string(access.ClassificationUnclassified) {
		t.Errorf("case with one unresolved alert = %+v, want UNCLASSIFIED", unresolvedRequirement)
	}
	assertAllowsCase(t, db, allUser, unresolvedRequirement, access.ActionCaseRead, false)
	if requirement := loadAlertRequirement(t, db, classifiedAlert); requirement.Classification != string(access.ClassificationUnclassified) {
		t.Errorf("classified alert linked to unresolved case = %+v, want UNCLASSIFIED", requirement)
	}

	invalidCase, _ := insertCase(t, db, "det-invalid")
	invalidAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-invalid", DetectionVersion: "1.0.0",
		Classification: "INVALID",
	})
	linkAlert(t, db, invalidCase, invalidAlert)
	invalidRequirement := loadCaseRequirement(t, db, invalidCase)
	if invalidRequirement.Classification != string(access.ClassificationInvalid) {
		t.Errorf("case with invalid alert = %+v, want INVALID", invalidRequirement)
	}
	assertAllowsCase(t, db, allUser, invalidRequirement, access.ActionCaseRead, false)
	if err := db.Exec(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, first_event_at, last_event_at,
		                    evidence_count, access_classification)
		VALUES ('det-invalid', '1.0.0', gen_random_uuid()::text, 1, '{}'::jsonb, '{}'::jsonb,
		        'Bad classification', 'HIGH', now(), now(), 1, 'BOGUS')`).Error; err == nil {
		t.Error("insert with unknown access_classification succeeded, want CHECK rejection")
	}
}

func TestAlertSnapshotDefaultsCanonicalAndRestrictiveTrigger(t *testing.T) {
	db := databasetest.New(t)

	legacyAlert := insertAlert(t, db, alertSeed{DetectionID: "det-legacy", DetectionVersion: "0.9.0", Legacy: true})
	legacy := loadAlertSnapshot(t, db, legacyAlert)
	if legacy.Classification != string(access.ClassificationUnclassified) || len(legacy.Tags) != 0 {
		t.Fatalf("legacy alert snapshot = %+v, want UNCLASSIFIED with no tags", legacy)
	}

	canonicalAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-canonical", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"hr", "identity"},
	})
	snapshot := loadAlertSnapshot(t, db, canonicalAlert)
	if snapshot.Classification != string(access.ClassificationClassified) ||
		!slices.Equal(snapshot.Tags, []string{"hr", "identity"}) {
		t.Fatalf("canonical alert snapshot = %+v, want CLASSIFIED [hr identity]", snapshot)
	}

	for _, bad := range []alertSeed{
		{DetectionID: "det-bad", DetectionVersion: "1.0.0", Classification: "CLASSIFIED", Tags: []string{"identity", "hr"}},
		{DetectionID: "det-bad", DetectionVersion: "1.0.0", Classification: "CLASSIFIED", Tags: []string{"Identity"}},
		{DetectionID: "det-bad", DetectionVersion: "1.0.0", Classification: "CLASSIFIED"},
		{DetectionID: "det-bad", DetectionVersion: "1.0.0", Classification: "CLASSIFIED", Tags: []string{"identity", "identity"}},
	} {
		if err := insertAlertRaw(db, bad); err == nil {
			t.Errorf("classified alert %+v succeeded, want canonical tag CHECK rejection", bad)
		}
	}

	if err := db.Exec("UPDATE alerts SET access_tags = ?::jsonb WHERE id = ?",
		`["identity"]`, canonicalAlert).Error; err == nil {
		t.Error("removing an access tag succeeded, want restrictive snapshot guard")
	}
	if err := db.Exec("UPDATE alerts SET access_tags = ?::jsonb WHERE id = ?",
		`["hr","identity","legal"]`, canonicalAlert).Error; err != nil {
		t.Errorf("adding an access tag: %v", err)
	}
	if err := db.Exec("UPDATE alerts SET access_classification = 'UNCLASSIFIED' WHERE id = ?",
		canonicalAlert).Error; err != nil {
		t.Errorf("tightening CLASSIFIED to UNCLASSIFIED: %v", err)
	}
	if err := db.Exec("UPDATE alerts SET access_classification = 'CLASSIFIED' WHERE id = ?",
		canonicalAlert).Error; err == nil {
		t.Error("clearing UNCLASSIFIED back to CLASSIFIED succeeded, want restrictive snapshot guard")
	}
	if err := db.Exec("UPDATE alerts SET access_classification = 'CLASSIFIED', access_tags = ?::jsonb WHERE id = ?",
		`["identity"]`, legacyAlert).Error; err == nil {
		t.Error("clearing legacy UNCLASSIFIED to CLASSIFIED succeeded, want restrictive snapshot guard")
	}
}

func TestCanonicalTagsUseByteOrderCollation(t *testing.T) {
	db := newICUCollatedDatabase(t)

	goOrder := []string{"a-b", "a_b", "aa"}
	normalized, err := access.NormalizeTags([]string{"aa", "a-b", "a_b"})
	if err != nil {
		t.Fatalf("NormalizeTags(punctuation) error = %v", err)
	}
	if !slices.Equal(normalized, goOrder) {
		t.Fatalf("NormalizeTags(punctuation) = %v, want Go byte order %v", normalized, goOrder)
	}

	var canonical, nonCanonical bool
	if err := db.Raw("SELECT access_tags_are_canonical(?::jsonb)", `["a-b","a_b","aa"]`).Scan(&canonical).Error; err != nil {
		t.Fatalf("check canonical tags: %v", err)
	}
	if !canonical {
		t.Fatal("access_tags_are_canonical rejected Go byte-sorted tags")
	}
	if err := db.Raw("SELECT access_tags_are_canonical(?::jsonb)", `["aa","a-b","a_b"]`).Scan(&nonCanonical).Error; err != nil {
		t.Fatalf("check non-canonical tags: %v", err)
	}
	if nonCanonical {
		t.Fatal("access_tags_are_canonical accepted non-canonical database-collated order")
	}

	alertID := insertAlert(t, db, alertSeed{
		DetectionID: "det-collation", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: goOrder,
	})
	snapshot := loadAlertSnapshot(t, db, alertID)
	if !slices.Equal(snapshot.Tags, goOrder) {
		t.Errorf("stored alert tags = %v, want %v", snapshot.Tags, goOrder)
	}

	caseID, _ := insertCase(t, db, "det-collation")
	for _, tag := range goOrder {
		linkedAlert := insertAlert(t, db, alertSeed{
			DetectionID: "det-collation", DetectionVersion: "1.0.0",
			Classification: "CLASSIFIED", Tags: []string{tag},
		})
		linkAlert(t, db, caseID, linkedAlert)
	}
	requirement := loadCaseRequirement(t, db, caseID)
	if requirement.Classification != string(access.ClassificationClassified) ||
		!slices.Equal(requirement.Tags, goOrder) {
		t.Errorf("case requirement = %+v, want CLASSIFIED %v", requirement, goOrder)
	}

	const role = "COLLATION_READER"
	insertRole(t, db, role)
	for _, tag := range goOrder {
		insertGrant(t, db, role, tag, access.ActionCaseRead)
	}
	user := insertUser(t, db, "collation@example.com", role)
	qualified := access.Snapshot{Classification: access.ClassificationClassified, Tags: goOrder}
	if !allowedFor(t, db, user, qualified, access.ActionCaseRead) {
		t.Error("access_allows denied Go byte-sorted canonical tags with all grants")
	}
}

func TestAccessAllowsFailsClosedOnNonArrayRequirements(t *testing.T) {
	db := databasetest.New(t)
	const role = "NON_ARRAY_READER"
	insertRole(t, db, role)
	insertGrant(t, db, role, "identity", access.ActionCaseRead)
	user := insertUser(t, db, "non-array@example.com", role)

	for _, raw := range []string{`{}`, `123`, `"identity"`, `null`} {
		t.Run(raw, func(t *testing.T) {
			var allowed bool
			err := db.Raw(
				"SELECT access_allows(?::uuid, ?::jsonb, 'CLASSIFIED', 'case:read')",
				user, raw,
			).Scan(&allowed).Error
			if err != nil {
				t.Fatalf("access_allows(%s) error = %v, want false without error", raw, err)
			}
			if allowed {
				t.Errorf("access_allows(%s) = true, want false", raw)
			}
		})
	}
	t.Run("sql null", func(t *testing.T) {
		var allowed bool
		err := db.Raw(
			"SELECT access_allows(?::uuid, NULL::jsonb, 'CLASSIFIED', 'case:read')",
			user,
		).Scan(&allowed).Error
		if err != nil {
			t.Fatalf("access_allows(NULL) error = %v, want false without error", err)
		}
		if allowed {
			t.Error("access_allows(NULL) = true, want false")
		}
	})
}

func TestPolicyRevisionAndPreviewAffectedAccounts(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()

	state, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy: %v", err)
	}
	if state.State != access.PolicyStatePreview || state.Revision != 1 || state.UpdatedBy != nil {
		t.Fatalf("initial policy = %+v, want PREVIEW revision 1 without updated_by", state)
	}
	grants, err := access.ListGrants(ctx, db)
	if err != nil {
		t.Fatalf("ListGrants: %v", err)
	}
	if len(grants) != 0 {
		t.Fatalf("initial grants = %+v, want none", grants)
	}

	identityCase, _ := insertCase(t, db, "det-identity")
	identityAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-identity", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"identity"},
	})
	linkAlert(t, db, identityCase, identityAlert)
	hrCase, _ := insertCase(t, db, "det-hr")
	hrAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-hr", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"hr"},
	})
	linkAlert(t, db, hrCase, hrAlert)

	coveredUser := insertUser(t, db, "covered@example.com", "READ_ONLY")
	partialUser := insertUser(t, db, "partial@example.com", "ANALYST")
	adminUser := insertUser(t, db, "admin@example.com", "ADMIN")
	disabledUser := insertUser(t, db, "disabled-preview@example.com", "READ_ONLY")
	if err := db.Exec("UPDATE users SET status = 'DISABLED' WHERE id = ?", disabledUser).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}

	grants = []access.Grant{
		{Role: "READ_ONLY", AccessTag: "hr", Permission: access.ActionAlertRead},
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionAlertRead},
		{Role: "READ_ONLY", AccessTag: "hr", Permission: access.ActionCaseRead},
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionCaseRead},
		{Role: "ANALYST", AccessTag: "identity", Permission: access.ActionCaseRead},
		{Role: "ANALYST", AccessTag: "identity", Permission: access.ActionAlertRead},
	}
	state, err = access.ReplaceGrants(ctx, db, adminUser, state.Revision, grants)
	if err != nil {
		t.Fatalf("ReplaceGrants: %v", err)
	}
	if state.State != access.PolicyStatePreview || state.Revision != 2 {
		t.Errorf("policy after replace = %+v, want PREVIEW revision 2", state)
	}
	if state.UpdatedBy == nil || *state.UpdatedBy != adminUser {
		t.Errorf("policy updated_by = %v, want %s", state.UpdatedBy, adminUser)
	}
	stored, err := access.ListGrants(ctx, db)
	if err != nil {
		t.Fatalf("ListGrants after replace: %v", err)
	}
	wantGrants := []access.Grant{
		{Role: "ANALYST", AccessTag: "identity", Permission: access.ActionAlertRead},
		{Role: "ANALYST", AccessTag: "identity", Permission: access.ActionCaseRead},
		{Role: "READ_ONLY", AccessTag: "hr", Permission: access.ActionAlertRead},
		{Role: "READ_ONLY", AccessTag: "hr", Permission: access.ActionCaseRead},
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionAlertRead},
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionCaseRead},
	}
	if !slices.Equal(stored, wantGrants) {
		t.Errorf("stored grants = %+v, want %+v", stored, wantGrants)
	}
	events, _, err := audit.List(ctx, db, audit.Filter{EventName: "simple_siem.access.policy_changed"}, 1, 20)
	if err != nil {
		t.Fatalf("list policy audit events: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("policy audit events = %d, want 1", len(events))
	}
	if events[0].ActorID == nil || *events[0].ActorID != adminUser || events[0].Action != "replace_grants" {
		t.Errorf("policy audit event = %+v, want actor %s action replace_grants", events[0], adminUser)
	}

	preview, err := access.LoadPreview(ctx, db)
	if err != nil {
		t.Fatalf("LoadPreview: %v", err)
	}
	if preview.State.State != access.PolicyStatePreview || preview.State.Revision != state.Revision {
		t.Errorf("preview state = %+v, want PREVIEW revision %d", preview.State, state.Revision)
	}
	if preview.UnresolvedAlerts != 0 || preview.UnresolvedCases != 0 {
		t.Errorf("preview unresolved = %d alerts, %d cases; want 0, 0", preview.UnresolvedAlerts, preview.UnresolvedCases)
	}
	affected := map[string]access.AffectedAccount{}
	for _, account := range preview.AffectedAccounts {
		affected[account.UserID] = account
	}
	if _, present := affected[coveredUser]; present {
		t.Errorf("fully covered READ_ONLY account appears affected: %+v", affected[coveredUser])
	}
	if _, present := affected[disabledUser]; present {
		t.Errorf("disabled account appears in affected list: %+v", affected[disabledUser])
	}
	partial, present := affected[partialUser]
	if !present || !slices.Contains(partial.DeniedActions, access.ActionCaseRead) {
		t.Errorf("partial analyst = %+v (present %t), want affected with denied case:read", partial, present)
	}
	if _, present := affected[adminUser]; !present {
		t.Error("ADMIN without data grants does not appear affected")
	}

	beforeRevision := state.Revision
	if _, err := access.ReplaceGrants(ctx, db, adminUser, beforeRevision-1, grants); !errors.Is(err, access.ErrRevisionConflict) {
		t.Errorf("stale ReplaceGrants error = %v, want ErrRevisionConflict", err)
	}
	tests := []struct {
		name   string
		grants []access.Grant
	}{
		{"invalid tag", []access.Grant{{Role: "ANALYST", AccessTag: "Identity", Permission: access.ActionCaseRead}}},
		{"invalid action", []access.Grant{{Role: "ANALYST", AccessTag: "identity", Permission: access.Action("user:read")}}},
		{"duplicate grant", []access.Grant{
			{Role: "ANALYST", AccessTag: "identity", Permission: access.ActionCaseRead},
			{Role: "ANALYST", AccessTag: "identity", Permission: access.ActionCaseRead},
		}},
		{"built-in ceiling", []access.Grant{{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionCaseWrite}}},
		{"unknown role", []access.Grant{{Role: "MISSING_ROLE", AccessTag: "identity", Permission: access.ActionCaseRead}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := access.ReplaceGrants(ctx, db, adminUser, beforeRevision, test.grants); err == nil {
				t.Fatal("ReplaceGrants accepted invalid grants")
			}
			current, err := access.CurrentPolicy(ctx, db)
			if err != nil {
				t.Fatalf("CurrentPolicy: %v", err)
			}
			if current.Revision != beforeRevision {
				t.Errorf("revision = %d after rejected replace, want %d", current.Revision, beforeRevision)
			}
			currentGrants, err := access.ListGrants(ctx, db)
			if err != nil {
				t.Fatalf("ListGrants: %v", err)
			}
			if !slices.Equal(currentGrants, wantGrants) {
				t.Errorf("grants changed after rejected replace: %+v", currentGrants)
			}
		})
	}

	cleared, err := access.ReplaceGrants(ctx, db, "", beforeRevision, nil)
	if err != nil {
		t.Fatalf("ReplaceGrants(clear): %v", err)
	}
	if cleared.State != access.PolicyStatePreview || cleared.Revision != beforeRevision+1 || cleared.UpdatedBy != nil {
		t.Errorf("cleared policy = %+v, want PREVIEW revision %d, no actor", cleared, beforeRevision+1)
	}
	if remaining, err := access.ListGrants(ctx, db); err != nil || len(remaining) != 0 {
		t.Errorf("grants after clear = %+v, %v; want none", remaining, err)
	}

	if err := db.Exec(
		"INSERT INTO access_grants (role_name, access_tag, permission) VALUES ('ANALYST', 'identity', 'case:read')",
	).Error; err != nil {
		t.Fatalf("direct grant insert: %v", err)
	}
	afterDirect, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy after direct grant: %v", err)
	}
	if afterDirect.Revision != cleared.Revision+1 {
		t.Errorf("revision after direct grant = %d, want %d", afterDirect.Revision, cleared.Revision+1)
	}
	if _, err := access.ReplaceGrants(ctx, db, adminUser, cleared.Revision, nil); !errors.Is(err, access.ErrRevisionConflict) {
		t.Errorf("ReplaceGrants with pre-direct revision error = %v, want ErrRevisionConflict", err)
	}
}

func TestHistoricalInventoryAndUnresolvedPreview(t *testing.T) {
	db := databasetest.New(t)
	ctx := context.Background()

	identityCase, _ := insertCase(t, db, "det-a")
	identityAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-a", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"identity"},
	})
	linkAlert(t, db, identityCase, identityAlert)
	hrCase, _ := insertCase(t, db, "det-a")
	hrAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-a", DetectionVersion: "1.0.0",
		Classification: "CLASSIFIED", Tags: []string{"hr"},
	})
	linkAlert(t, db, hrCase, hrAlert)
	legacyCase, _ := insertCase(t, db, "det-b")
	legacyAlert := insertAlert(t, db, alertSeed{DetectionID: "det-b", DetectionVersion: "1.1.0", Legacy: true})
	linkAlert(t, db, legacyCase, legacyAlert)
	invalidAlert := insertAlert(t, db, alertSeed{
		DetectionID: "det-c", DetectionVersion: "2.0.0", Classification: "INVALID",
	})

	inventory, err := access.LoadInventory(ctx, db)
	if err != nil {
		t.Fatalf("LoadInventory: %v", err)
	}
	assertAlertInventory(t, inventory, access.AlertInventoryEntry{
		DetectionID: "det-a", DetectionVersion: "1.0.0",
		Classification: access.ClassificationClassified, Tags: []string{"identity"}, Count: 1,
	})
	assertAlertInventory(t, inventory, access.AlertInventoryEntry{
		DetectionID: "det-a", DetectionVersion: "1.0.0",
		Classification: access.ClassificationClassified, Tags: []string{"hr"}, Count: 1,
	})
	assertAlertInventory(t, inventory, access.AlertInventoryEntry{
		DetectionID: "det-b", DetectionVersion: "1.1.0",
		Classification: access.ClassificationUnclassified, Tags: []string{}, Count: 1,
	})
	assertAlertInventory(t, inventory, access.AlertInventoryEntry{
		DetectionID: "det-c", DetectionVersion: "2.0.0",
		Classification: access.ClassificationInvalid, Tags: []string{}, Count: 1,
	})
	if len(inventory.Alerts) != 4 {
		t.Errorf("alert inventory entries = %d, want 4: %+v", len(inventory.Alerts), inventory.Alerts)
	}
	if len(inventory.Cases) != 3 {
		t.Errorf("case inventory entries = %d, want 3: %+v", len(inventory.Cases), inventory.Cases)
	}
	assertCaseInventory(t, inventory, access.CaseInventoryEntry{
		DetectionID: "det-a", Classification: access.ClassificationClassified,
		Tags: []string{"identity"}, Count: 1,
	})
	assertCaseInventory(t, inventory, access.CaseInventoryEntry{
		DetectionID: "det-a", Classification: access.ClassificationClassified,
		Tags: []string{"hr"}, Count: 1,
	})
	assertCaseInventory(t, inventory, access.CaseInventoryEntry{
		DetectionID: "det-b", Classification: access.ClassificationUnclassified,
		Tags: []string{}, Count: 1,
	})
	if snapshot := loadAlertSnapshot(t, db, legacyAlert); snapshot.Classification != string(access.ClassificationUnclassified) {
		t.Errorf("inventory changed legacy alert to %+v", snapshot)
	}
	if snapshot := loadAlertSnapshot(t, db, invalidAlert); snapshot.Classification != string(access.ClassificationInvalid) {
		t.Errorf("inventory changed invalid alert to %+v", snapshot)
	}

	coveredUser := insertUser(t, db, "inventory-covered@example.com", "READ_ONLY")
	state, err := access.CurrentPolicy(ctx, db)
	if err != nil {
		t.Fatalf("CurrentPolicy: %v", err)
	}
	state, err = access.ReplaceGrants(ctx, db, "", state.Revision, []access.Grant{
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionAlertRead},
		{Role: "READ_ONLY", AccessTag: "hr", Permission: access.ActionAlertRead},
		{Role: "READ_ONLY", AccessTag: "identity", Permission: access.ActionCaseRead},
		{Role: "READ_ONLY", AccessTag: "hr", Permission: access.ActionCaseRead},
	})
	if err != nil {
		t.Fatalf("ReplaceGrants: %v", err)
	}
	preview, err := access.LoadPreview(ctx, db)
	if err != nil {
		t.Fatalf("LoadPreview: %v", err)
	}
	if preview.UnresolvedAlerts != 2 || preview.UnresolvedCases != 1 {
		t.Errorf("unresolved preview = %d alerts, %d cases; want 2, 1", preview.UnresolvedAlerts, preview.UnresolvedCases)
	}
	if preview.State.Revision != state.Revision || preview.State.State != access.PolicyStatePreview {
		t.Errorf("preview state = %+v, want PREVIEW revision %d", preview.State, state.Revision)
	}
	affected := map[string]access.AffectedAccount{}
	for _, account := range preview.AffectedAccounts {
		affected[account.UserID] = account
	}
	account, present := affected[coveredUser]
	if !present || !slices.Contains(account.DeniedActions, access.ActionAlertRead) {
		t.Errorf("covered user with unresolved legacy alert = %+v (present %t), want affected for alert:read", account, present)
	}
	if after, err := access.CurrentPolicy(ctx, db); err != nil || after.Revision != state.Revision {
		t.Errorf("preview changed policy revision: %+v, %v", after, err)
	}
}

// newICUCollatedDatabase forces a non-C default collation so the ordering
// regression is active regardless of the host PostgreSQL locale.
func newICUCollatedDatabase(t *testing.T) *gorm.DB {
	t.Helper()
	base, baseURL := databasetest.NewUnmigrated(t)
	var baseName string
	if err := base.Raw("SELECT current_database()").Scan(&baseName).Error; err != nil {
		t.Fatalf("read base database name: %v", err)
	}
	icuName := baseName + "_icu"
	if err := base.Exec("CREATE DATABASE " + icuName +
		" WITH TEMPLATE template0 ENCODING 'UTF8' LOCALE_PROVIDER icu ICU_LOCALE 'en-US'").Error; err != nil {
		t.Fatalf("create ICU-collated test database: %v", err)
	}
	var testDatabase *gorm.DB
	t.Cleanup(func() {
		if testDatabase != nil {
			if sqlDatabase, err := testDatabase.DB(); err == nil {
				_ = sqlDatabase.Close()
			}
		}
		if err := base.Exec("DROP DATABASE IF EXISTS " + icuName + " WITH (FORCE)").Error; err != nil {
			t.Errorf("drop ICU-collated test database: %v", err)
		}
	})
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse test database URL: %v", err)
	}
	parsedURL.Path = "/" + icuName
	testDatabase, err = database.Open(context.Background(), config.Config{DatabaseURL: parsedURL.String()})
	if err != nil {
		t.Fatalf("open ICU-collated test database: %v", err)
	}
	if _, err := database.Migrate(context.Background(), testDatabase); err != nil {
		t.Fatalf("migrate ICU-collated test database: %v", err)
	}
	return testDatabase
}

func insertUser(t *testing.T, db *gorm.DB, email string, roles ...string) string {
	t.Helper()
	var userID string
	err := db.Raw(
		"INSERT INTO users (email, display_name, status) VALUES (?, ?, 'ACTIVE') RETURNING id::text",
		email, "Test "+email,
	).Scan(&userID).Error
	if err != nil {
		t.Fatalf("insert user %q: %v", email, err)
	}
	for _, role := range roles {
		assignRole(t, db, userID, role)
	}
	return userID
}

func assignRole(t *testing.T, db *gorm.DB, userID, role string) {
	t.Helper()
	if err := db.Exec("INSERT INTO user_roles (user_id, role_name) VALUES (?, ?)", userID, role).Error; err != nil {
		t.Fatalf("assign role %s to %s: %v", role, userID, err)
	}
}

func insertRole(t *testing.T, db *gorm.DB, name string) {
	t.Helper()
	if err := db.Exec("INSERT INTO roles (name, description) VALUES (?, ?)", name, name).Error; err != nil {
		t.Fatalf("insert role %s: %v", name, err)
	}
}

func insertGrant(t *testing.T, db *gorm.DB, role, tag string, permissions ...access.Action) {
	t.Helper()
	for _, permission := range permissions {
		err := db.Exec(
			"INSERT INTO access_grants (role_name, access_tag, permission) VALUES (?, ?, ?)",
			role, tag, string(permission),
		).Error
		if err != nil {
			t.Fatalf("insert grant %s %s %s: %v", role, tag, permission, err)
		}
	}
}

func insertAlert(t *testing.T, db *gorm.DB, seed alertSeed) string {
	t.Helper()
	var alertID string
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		alertID, err = insertAlertWith(tx, seed)
		return err
	}); err != nil {
		t.Fatalf("insert alert %+v: %v", seed, err)
	}
	return alertID
}

func insertAlertRaw(db *gorm.DB, seed alertSeed) error {
	_, err := insertAlertWith(db, seed)
	return err
}

func insertAlertWith(db *gorm.DB, seed alertSeed) (string, error) {
	if seed.DetectionID == "" {
		seed.DetectionID = "det-default"
	}
	if seed.DetectionVersion == "" {
		seed.DetectionVersion = "1.0.0"
	}
	var alertID string
	if seed.Legacy {
		err := db.Raw(`
			INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
			                    identity, subject, summary, severity, status, coalescing,
			                    first_event_at, last_event_at, evidence_count, occurrence_count)
			VALUES (?, ?, gen_random_uuid()::text, 1, '{}'::jsonb, '{}'::jsonb, 'Seed alert', 'HIGH',
			        'OPEN', false, now() - interval '5 minutes', now(), 1, 1)
			RETURNING id::text`, seed.DetectionID, seed.DetectionVersion).Scan(&alertID).Error
		return alertID, err
	}
	classification := seed.Classification
	if classification == "" {
		classification = string(access.ClassificationUnclassified)
	}
	tags := seed.Tags
	if tags == nil {
		tags = []string{}
	}
	encoded, err := json.Marshal(tags)
	if err != nil {
		return "", err
	}
	err = db.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, coalescing,
		                    first_event_at, last_event_at, evidence_count, occurrence_count,
		                    access_classification, access_tags)
		VALUES (?, ?, gen_random_uuid()::text, 1, '{}'::jsonb, '{}'::jsonb, 'Seed alert', 'HIGH',
		        'OPEN', false, now() - interval '5 minutes', now(), 1, 1, ?, ?::jsonb)
		RETURNING id::text`, seed.DetectionID, seed.DetectionVersion, classification, string(encoded)).Scan(&alertID).Error
	return alertID, err
}

func insertCase(t *testing.T, db *gorm.DB, detectionID string) (string, int64) {
	t.Helper()
	var inserted struct {
		ID         string `gorm:"column:id"`
		CaseNumber int64  `gorm:"column:case_number"`
	}
	err := db.Raw(`
		INSERT INTO cases (title, severity, detection_id, first_event_at, last_event_at)
		VALUES ('Preview case', 'HIGH', ?, now() - interval '5 minutes', now())
		RETURNING id::text AS id, case_number`,
		detectionID).Scan(&inserted).Error
	if err != nil {
		t.Fatalf("insert case for %s: %v", detectionID, err)
	}
	return inserted.ID, inserted.CaseNumber
}

func linkAlert(t *testing.T, db *gorm.DB, caseID, alertID string) {
	t.Helper()
	if err := db.Exec("INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)", caseID, alertID).Error; err != nil {
		t.Fatalf("link alert %s to case %s: %v", alertID, caseID, err)
	}
}

func loadCaseRequirement(t *testing.T, db *gorm.DB, caseID string) storedRequirement {
	t.Helper()
	return loadRequirement(t, db, "case_access_requirements", "case_id", caseID)
}

func loadAlertRequirement(t *testing.T, db *gorm.DB, alertID string) storedRequirement {
	t.Helper()
	return loadRequirement(t, db, "alert_access_requirements", "alert_id", alertID)
}

func loadRequirement(t *testing.T, db *gorm.DB, view, keyColumn, id string) storedRequirement {
	t.Helper()
	var row struct {
		Classification string `gorm:"column:access_classification"`
		Tags           string `gorm:"column:access_tags"`
	}
	err := db.Raw(
		"SELECT access_classification, access_tags::text AS access_tags FROM "+view+" WHERE "+keyColumn+" = ?",
		id,
	).Scan(&row).Error
	if err != nil {
		t.Fatalf("load %s requirement for %s: %v", view, id, err)
	}
	var tags []string
	if err := json.Unmarshal([]byte(row.Tags), &tags); err != nil {
		t.Fatalf("decode %s tags %q: %v", view, row.Tags, err)
	}
	return storedRequirement{Classification: row.Classification, Tags: tags}
}

func loadAlertSnapshot(t *testing.T, db *gorm.DB, alertID string) storedRequirement {
	t.Helper()
	var row struct {
		Classification string `gorm:"column:access_classification"`
		Tags           string `gorm:"column:access_tags"`
	}
	err := db.Raw(
		"SELECT access_classification, access_tags::text AS access_tags FROM alerts WHERE id = ?",
		alertID,
	).Scan(&row).Error
	if err != nil {
		t.Fatalf("load alert %s snapshot: %v", alertID, err)
	}
	var tags []string
	if err := json.Unmarshal([]byte(row.Tags), &tags); err != nil {
		t.Fatalf("decode alert tags %q: %v", row.Tags, err)
	}
	return storedRequirement{Classification: row.Classification, Tags: tags}
}

func allowedFor(t *testing.T, db *gorm.DB, userID string, requirement access.Snapshot, action access.Action) bool {
	t.Helper()
	allowed, err := access.Allows(context.Background(), db, userID, requirement, action)
	if err != nil {
		t.Fatalf("Allows(%s): %v", action, err)
	}
	return allowed
}

func assertAllowsCase(t *testing.T, db *gorm.DB, userID string, requirement storedRequirement, action access.Action, want bool) {
	t.Helper()
	snapshot := access.Snapshot{
		Classification: access.Classification(requirement.Classification),
		Tags:           requirement.Tags,
	}
	if got := allowedFor(t, db, userID, snapshot, action); got != want {
		t.Errorf("Allows(%s, %+v) = %t, want %t", action, requirement, got, want)
	}
}

func assertAllowsAlert(t *testing.T, db *gorm.DB, userID string, requirement storedRequirement, action access.Action, want bool) {
	t.Helper()
	assertAllowsCase(t, db, userID, requirement, action, want)
}

func assertAlertInventory(t *testing.T, inventory access.Inventory, want access.AlertInventoryEntry) {
	t.Helper()
	for _, entry := range inventory.Alerts {
		if entry.DetectionID == want.DetectionID && entry.DetectionVersion == want.DetectionVersion &&
			entry.Classification == want.Classification && slices.Equal(entry.Tags, want.Tags) &&
			entry.Count == want.Count {
			return
		}
	}
	t.Errorf("alert inventory lacks %+v: %+v", want, inventory.Alerts)
}

func assertCaseInventory(t *testing.T, inventory access.Inventory, want access.CaseInventoryEntry) {
	t.Helper()
	for _, entry := range inventory.Cases {
		if entry.DetectionID == want.DetectionID && entry.Classification == want.Classification &&
			slices.Equal(entry.Tags, want.Tags) && entry.Count == want.Count {
			return
		}
	}
	t.Errorf("case inventory lacks %+v: %+v", want, inventory.Cases)
}

func TestAllowedTagsMatchesAccessAllowsAcrossMixedRolesAndRevocation(t *testing.T) {
	db := databasetest.New(t)
	if err := db.Exec("UPDATE access_policy SET state = 'ACTIVE' WHERE id").Error; err != nil {
		t.Fatalf("activate policy: %v", err)
	}
	insertGrant(t, db, "READ_ONLY", "identity", access.ActionAlertRead, access.ActionCaseRead)
	insertGrant(t, db, "ANALYST", "hr",
		access.ActionAlertRead, access.ActionCaseRead, access.ActionCaseWrite,
		access.ActionCaseClose, access.ActionCaseMerge)
	userID := insertUser(t, db, "mixed-roles@example.com", "READ_ONLY", "ANALYST")

	scope, err := access.LoadScope(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("LoadScope: %v", err)
	}
	if !scope.Active() {
		t.Fatal("LoadScope active = false, want true")
	}
	requirements := []struct {
		name  string
		tags  []string
		read  bool
		write bool
	}{
		{"identity", []string{"identity"}, true, false},
		{"hr", []string{"hr"}, true, true},
		{"mixed", []string{"hr", "identity"}, true, false},
		{"general", []string{"general"}, false, false},
	}
	for _, action := range []access.Action{
		access.ActionCaseRead, access.ActionAlertRead, access.ActionCaseWrite,
		access.ActionCaseClose, access.ActionCaseMerge,
	} {
		for _, test := range requirements {
			want := test.read
			if action != access.ActionCaseRead && action != access.ActionAlertRead {
				want = test.write
			}
			requirement := access.Snapshot{
				Classification: access.ClassificationClassified,
				Tags:           test.tags,
			}
			got := allowedFor(t, db, userID, requirement, action)
			if got != want {
				t.Errorf("Allows(%s, %v) = %t, want %t", action, test.tags, got, want)
			}
			raw := scope.AllowedTags(action)
			var allowed []string
			if err := json.Unmarshal([]byte(raw), &allowed); err != nil {
				t.Fatalf("decode allowed tags %q: %v", raw, err)
			}
			subset := true
			for _, tag := range test.tags {
				if !slices.Contains(allowed, tag) {
					subset = false
				}
			}
			if subset != want {
				t.Errorf("AllowedTags(%s) = %v, subset %v want %t", action, allowed, test.tags, want)
			}
		}
	}

	// Revocation is visible on the next scope load.
	if err := db.Exec(
		"DELETE FROM access_grants WHERE role_name = 'READ_ONLY' AND access_tag = 'identity'",
	).Error; err != nil {
		t.Fatalf("revoke identity grant: %v", err)
	}
	revoked, err := access.LoadScope(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("LoadScope after revocation: %v", err)
	}
	identity := access.Snapshot{
		Classification: access.ClassificationClassified,
		Tags:           []string{"identity"},
	}
	if allowedFor(t, db, userID, identity, access.ActionCaseRead) {
		t.Error("identity read stayed allowed after revocation")
	}
	if tags := revoked.AllowedTags(access.ActionCaseRead); tags != `["hr"]` {
		t.Errorf("allowed tags after revocation = %s, want [hr]", tags)
	}

	// Disabled users have no allowed tags, and PREVIEW yields an inactive scope.
	if err := db.Exec("UPDATE users SET status = 'DISABLED' WHERE id = ?", userID).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}
	disabled, err := access.LoadScope(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("LoadScope disabled: %v", err)
	}
	if disabled.AllowedTags(access.ActionCaseRead) != "[]" {
		t.Errorf("disabled allowed tags = %s, want []", disabled.AllowedTags(access.ActionCaseRead))
	}
	if err := db.Exec("UPDATE access_policy SET state = 'PREVIEW' WHERE id").Error; err != nil {
		t.Fatalf("set preview: %v", err)
	}
	preview, err := access.LoadScope(context.Background(), db, userID)
	if err != nil {
		t.Fatalf("LoadScope preview: %v", err)
	}
	if preview.Active() {
		t.Error("PREVIEW scope Active() = true, want false")
	}
	if condition, _ := preview.CaseCondition("cases.id", access.ActionCaseRead); condition != "" {
		t.Errorf("PREVIEW CaseCondition = %q, want empty", condition)
	}
}

package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"gorm.io/gorm"
)

type policyGrantBody struct {
	Role       string `json:"role"`
	AccessTag  string `json:"accessTag"`
	Permission string `json:"permission"`
}

type policyPreviewBody struct {
	Status           string `json:"status"`
	Revision         int64  `json:"revision"`
	ExpectedRevision int64  `json:"expectedRevision"`
	Proposed         struct {
		Version int `json:"version"`
		Roles   []struct {
			Name   string `json:"name"`
			Grants []struct {
				AccessTag   string   `json:"accessTag"`
				Permissions []string `json:"permissions"`
			} `json:"grants"`
		} `json:"roles"`
	} `json:"proposed"`
	YAML string `json:"yaml"`
	Diff struct {
		AddedRoles    []string          `json:"addedRoles"`
		RemovedRoles  []string          `json:"removedRoles"`
		AddedGrants   []policyGrantBody `json:"addedGrants"`
		RemovedGrants []policyGrantBody `json:"removedGrants"`
	} `json:"diff"`
	AffectedAccounts []struct {
		UserID        string            `json:"userId"`
		DisplayName   string            `json:"displayName"`
		Roles         []string          `json:"roles"`
		AddedGrants   []policyGrantBody `json:"addedGrants"`
		RemovedGrants []policyGrantBody `json:"removedGrants"`
	} `json:"affectedAccounts"`
	Fingerprint string `json:"fingerprint"`
}

type policySnapshotBody struct {
	State                 string  `json:"state"`
	Revision              int64   `json:"revision"`
	UpdatedAt             string  `json:"updatedAt"`
	UpdatedBy             *string `json:"updatedBy"`
	ActivatedAt           *string `json:"activatedAt"`
	ActivatedBy           *string `json:"activatedBy"`
	ActivationFingerprint *string `json:"activationFingerprint"`
	Policy                struct {
		Version int `json:"version"`
		Roles   []struct {
			Name   string `json:"name"`
			Grants []struct {
				AccessTag   string   `json:"accessTag"`
				Permissions []string `json:"permissions"`
			} `json:"grants"`
		} `json:"roles"`
	} `json:"policy"`
	YAML              string `json:"yaml"`
	ActivationPreview struct {
		Revision  int64 `json:"revision"`
		Inventory struct {
			Alerts []struct {
				DetectionID      string   `json:"detectionId"`
				DetectionVersion string   `json:"detectionVersion"`
				Classification   string   `json:"classification"`
				Tags             []string `json:"tags"`
				Count            int64    `json:"count"`
			} `json:"alerts"`
			Cases []struct {
				DetectionID    string   `json:"detectionId"`
				Classification string   `json:"classification"`
				Tags           []string `json:"tags"`
				Count          int64    `json:"count"`
			} `json:"cases"`
		} `json:"inventory"`
		UnresolvedAlerts int64  `json:"unresolvedAlerts"`
		UnresolvedCases  int64  `json:"unresolvedCases"`
		Fingerprint      string `json:"fingerprint"`
		AffectedAccounts []struct {
			UserID        string   `json:"userId"`
			DisplayName   string   `json:"displayName"`
			Roles         []string `json:"roles"`
			DeniedActions []string `json:"deniedActions"`
		} `json:"affectedAccounts"`
	} `json:"activationPreview"`
}

type httptestResponse struct {
	code   int
	body   []byte
	header http.Header
}

func decodePolicySnapshot(t *testing.T, responseBody []byte) policySnapshotBody {
	t.Helper()
	var body policySnapshotBody
	decodeJSONBytes(t, responseBody, &body)
	return body
}

func decodeJSONBytes(t *testing.T, data []byte, destination any) {
	t.Helper()
	if err := json.Unmarshal(data, destination); err != nil {
		t.Fatalf("decode JSON body %s: %v", data, err)
	}
}

func decodePolicyPreview(t *testing.T, responseBody []byte) policyPreviewBody {
	t.Helper()
	var body policyPreviewBody
	decodeJSONBytes(t, responseBody, &body)
	return body
}

func getPolicySnapshot(t *testing.T, router http.Handler, token string) (policySnapshotBody, []byte) {
	t.Helper()
	response := get(router, "/api/v1/access-policy", "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/access-policy = %d: %s", response.Code, response.Body)
	}
	assertNoStore(t, response)
	return decodePolicySnapshot(t, response.Body.Bytes()), response.Body.Bytes()
}

func postJSON(t *testing.T, router http.Handler, path, token, body string) *httptestResponse {
	t.Helper()
	response := sendJSONWithHeaders(router, http.MethodPost, path, bearer(token), body)
	return &httptestResponse{code: response.Code, body: response.Body.Bytes(), header: response.Header().Clone()}
}

func previewPolicyJSON(
	t *testing.T, router http.Handler, token string, expectedRevision int64, policyJSON string,
) (policyPreviewBody, []byte) {
	t.Helper()
	response := postJSON(t, router, "/api/v1/access-policy/preview", token, fmt.Sprintf(
		`{"expectedRevision":%d,"policy":%s}`, expectedRevision, policyJSON,
	))
	if response.code != http.StatusOK {
		t.Fatalf("POST preview = %d: %s", response.code, response.body)
	}
	return decodePolicyPreview(t, response.body), response.body
}

func applyPolicyJSON(
	t *testing.T, router http.Handler, token string, expectedRevision int64, fingerprint, policyJSON string,
) policySnapshotBody {
	t.Helper()
	response := postJSON(t, router, "/api/v1/access-policy/apply", token, fmt.Sprintf(
		`{"expectedRevision":%d,"previewFingerprint":%q,"policy":%s}`,
		expectedRevision, fingerprint, policyJSON,
	))
	if response.code != http.StatusOK {
		t.Fatalf("POST apply = %d: %s", response.code, response.body)
	}
	assertNoStoreForBody(t, response.header)
	return decodePolicySnapshot(t, response.body)
}

func assertNoStoreForBody(t *testing.T, header http.Header) {
	t.Helper()
	if header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", header.Get("Cache-Control"))
	}
}

func TestPolicyEndpointsRequireAdminAndRoundTripYAML(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, adminToken := apiAdmin(t, router, service)
	analyst := apiCreateUser(t, service, admin, analystEmail, "Analyst", "ANALYST")
	apiActivateUser(t, service, admin, analyst.User.ID, analystPassword)
	analystToken := loginTokenFor(t, router, analystEmail, analystPassword)
	apiInsertPermissionRole(t, database, "CONFIG_EDITOR", "config:read", "config:write")
	editor := apiCreateUser(t, service, admin, "config@example.com", "Config Editor", "CONFIG_EDITOR")
	const editorPassword = "config editor horse battery"
	apiActivateUser(t, service, admin, editor.User.ID, editorPassword)
	editorToken := loginTokenFor(t, router, "config@example.com", editorPassword)

	for _, request := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"analyst read", http.MethodGet, "/api/v1/access-policy", ""},
		{"analyst preview", http.MethodPost, "/api/v1/access-policy/preview", `{"expectedRevision":1,"policy":{"version":1,"roles":[]}}`},
		{"analyst apply", http.MethodPost, "/api/v1/access-policy/apply", `{"expectedRevision":1,"previewFingerprint":"x","policy":{"version":1,"roles":[]}}`},
		{"analyst activate", http.MethodPost, "/api/v1/access-policy/activate", `{"expectedRevision":1,"previewFingerprint":"x","confirmAccessLoss":true,"confirmWritersUpgraded":true}`},
		{"analyst mapping preview", http.MethodPost, "/api/v1/access-policy/historical-mappings/preview", `{"rules":[]}`},
		{"config editor read", http.MethodGet, "/api/v1/access-policy", ""},
		{"config editor apply", http.MethodPost, "/api/v1/access-policy/apply", `{"expectedRevision":1,"previewFingerprint":"x","policy":{"version":1,"roles":[]}}`},
	} {
		t.Run(request.name, func(t *testing.T) {
			token := analystToken
			if strings.HasPrefix(request.name, "config editor") {
				token = editorToken
			}
			response := caseRequest(router, request.method, request.path, request.body, token)
			if response.Code != http.StatusForbidden {
				t.Fatalf("%s %s = %d, want 403: %s", request.method, request.path, response.Code, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, "FORBIDDEN", "permission denied")
		})
	}

	snapshot, _ := getPolicySnapshot(t, router, adminToken)
	if snapshot.State != "PREVIEW" || snapshot.Revision != 1 || snapshot.Policy.Version != 1 ||
		len(snapshot.Policy.Roles) != 0 || !strings.Contains(snapshot.YAML, "version: 1") {
		t.Fatalf("initial policy snapshot = %+v, want PREVIEW revision 1 empty roles", snapshot)
	}
	if snapshot.ActivationPreview.Revision != 1 || snapshot.ActivationPreview.Fingerprint == "" ||
		snapshot.ActivationPreview.UnresolvedAlerts != 0 || snapshot.ActivationPreview.UnresolvedCases != 0 ||
		snapshot.ActivationPreview.Inventory.Alerts == nil ||
		snapshot.ActivationPreview.Inventory.Cases == nil ||
		snapshot.ActivationPreview.AffectedAccounts == nil {
		t.Errorf("initial activation preview = %+v, want empty bounded preview structures", snapshot.ActivationPreview)
	}

	for _, test := range []struct {
		name string
		body string
	}{
		{"malformed YAML", `{"expectedRevision":1,"yaml":"version: ["}`},
		{"unknown permission", `{"expectedRevision":1,"yaml":"version: 1\nroles:\n  - name: READER\n    grants:\n      - accessTag: identity\n        permissions: [case:export]\n"}`},
		{"duplicate grant", `{"expectedRevision":1,"yaml":"version: 1\nroles:\n  - name: READER\n    grants:\n      - accessTag: identity\n        permissions: [case:read, case:read]\n"}`},
		{"wrong version", `{"expectedRevision":1,"yaml":"version: 2\nroles: []\n"}`},
		{"missing source", `{"expectedRevision":1}`},
		{"both sources", `{"expectedRevision":1,"yaml":"version: 1\nroles: []\n","policy":{"version":1,"roles":[]}}`},
		{"unknown body field", `{"expectedRevision":1,"policy":{"version":1,"roles":[]},"extra":true}`},
		{"invalid revision", `{"expectedRevision":0,"policy":{"version":1,"roles":[]}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := caseRequest(router, http.MethodPost, "/api/v1/access-policy/preview", test.body, adminToken)
			if response.Code != http.StatusBadRequest {
				t.Errorf("preview %s = %d, want 400: %s", test.name, response.Code, response.Body)
			}
			assertErrorCode(t, response, "VALIDATION_ERROR", "")
		})
	}
	afterInvalid, _ := getPolicySnapshot(t, router, adminToken)
	if afterInvalid.Revision != 1 || len(afterInvalid.Policy.Roles) != 0 {
		t.Errorf("invalid previews changed policy: %+v", afterInvalid)
	}

	const rolePolicy = `{
		"version": 1,
		"roles": [{
			"name": "POLICY_READER",
			"grants": [{"accessTag": "identity", "permissions": ["case:read", "alert:read"]}]
		}]
	}`
	preview, previewRaw := previewPolicyJSON(t, router, adminToken, 1, rolePolicy)
	if preview.Status != "applicable" || preview.Revision != 1 || preview.ExpectedRevision != 1 ||
		preview.Fingerprint == "" || !strings.Contains(preview.YAML, "POLICY_READER") {
		t.Errorf("preview = %+v, want applicable revision 1 with canonical YAML", preview)
	}
	if !slices.Equal(preview.Diff.AddedRoles, []string{"POLICY_READER"}) ||
		len(preview.Diff.AddedGrants) != 2 || len(preview.Diff.RemovedGrants) != 0 {
		t.Errorf("preview diff = %+v, want added role and two grants", preview.Diff)
	}
	if len(preview.Proposed.Roles) != 1 || preview.Proposed.Roles[0].Name != "POLICY_READER" ||
		!slices.Equal(preview.Proposed.Roles[0].Grants[0].Permissions, []string{"alert:read", "case:read"}) {
		t.Errorf("preview proposed = %+v", preview.Proposed)
	}
	if strings.Contains(preview.YAML, "@example.com") || strings.Contains(string(previewRaw), "@example.com") {
		t.Errorf("preview leaked account data: %s", previewRaw)
	}

	wrongFingerprint := postJSON(t, router, "/api/v1/access-policy/apply", adminToken, fmt.Sprintf(
		`{"expectedRevision":1,"previewFingerprint":"wrong","policy":%s}`, rolePolicy,
	))
	if wrongFingerprint.code != http.StatusConflict || !strings.Contains(string(wrongFingerprint.body), "VERSION_CONFLICT") {
		t.Errorf("apply with stale fingerprint = %d: %s", wrongFingerprint.code, wrongFingerprint.body)
	}
	applied := applyPolicyJSON(t, router, adminToken, 1, preview.Fingerprint, rolePolicy)
	if applied.State != "PREVIEW" || applied.Revision != 2 ||
		len(applied.Policy.Roles) != 1 || applied.Policy.Roles[0].Name != "POLICY_READER" {
		t.Errorf("applied snapshot = %+v, want PREVIEW revision 2 with POLICY_READER", applied)
	}
	if strings.Contains(applied.YAML, "admin@example.com") || strings.Contains(applied.YAML, "policy-reader") {
		t.Errorf("applied snapshot YAML leaked identities: %s", applied.YAML)
	}

	var auditCount int64
	if err := database.Raw(`
		SELECT count(*) FROM audit_events
		WHERE event_name = 'simple_siem.access.policy_changed' AND action = 'apply_policy'`).Scan(&auditCount).Error; err != nil {
		t.Fatalf("count policy audit: %v", err)
	}
	if auditCount != 1 {
		t.Errorf("policy audit events = %d, want 1", auditCount)
	}

	rolesResponse := get(router, "/api/v1/roles", "", bearer(adminToken))
	if rolesResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/roles = %d: %s", rolesResponse.Code, rolesResponse.Body)
	}
	var rolesBody struct {
		Data []struct {
			Name        string   `json:"name"`
			BuiltIn     *bool    `json:"builtIn"`
			Permissions []string `json:"permissions"`
			Grants      []struct {
				AccessTag   string   `json:"accessTag"`
				Permissions []string `json:"permissions"`
			} `json:"grants"`
		} `json:"data"`
	}
	decodeJSON(t, rolesResponse, &rolesBody)
	foundCustom := false
	foundBuiltIn := false
	for _, role := range rolesBody.Data {
		if role.Name == "POLICY_READER" {
			foundCustom = true
			if role.BuiltIn == nil || *role.BuiltIn || !slices.Equal(role.Permissions, []string{"alert:read", "case:read"}) ||
				len(role.Grants) != 1 || role.Grants[0].AccessTag != "identity" ||
				!slices.Equal(role.Grants[0].Permissions, []string{"alert:read", "case:read"}) {
				t.Errorf("custom role = %+v, want builtIn false, derived permissions and identity grants", role)
			}
		}
		if role.Name == "ADMIN" {
			foundBuiltIn = true
			if role.BuiltIn == nil || !*role.BuiltIn || role.Grants == nil {
				t.Errorf("ADMIN role = %+v, want builtIn true and non-nil grants", role)
			}
		}
	}
	if !foundCustom || !foundBuiltIn {
		t.Errorf("roles response lacks built-in or custom role: %+v", rolesBody.Data)
	}

	// YAML round-trip is unchanged and applies no duplicate event.
	roundTrip := postJSON(t, router, "/api/v1/access-policy/preview", adminToken, fmt.Sprintf(
		`{"expectedRevision":2,"yaml":%q}`, applied.YAML,
	))
	if roundTrip.code != http.StatusOK {
		t.Fatalf("YAML round-trip preview = %d: %s", roundTrip.code, roundTrip.body)
	}
	roundTripPreview := decodePolicyPreview(t, roundTrip.body)
	if roundTripPreview.Status != "unchanged" || roundTripPreview.Fingerprint == "" {
		t.Errorf("round-trip preview = %+v, want unchanged", roundTripPreview)
	}
	unchangedApply := postJSON(t, router, "/api/v1/access-policy/apply", adminToken, fmt.Sprintf(
		`{"expectedRevision":2,"previewFingerprint":%q,"yaml":%q}`,
		roundTripPreview.Fingerprint, applied.YAML,
	))
	if unchangedApply.code != http.StatusConflict || !strings.Contains(string(unchangedApply.body), "STATE_CONFLICT") {
		t.Errorf("apply unchanged = %d: %s", unchangedApply.code, unchangedApply.body)
	}

	// A second writer advances the revision; old preview is stale and rejected.
	secondPolicy := `{"version":1,"roles":[
		{"name":"POLICY_READER","grants":[{"accessTag":"identity","permissions":["case:read","alert:read"]}]},
		{"name":"READ_ONLY","grants":[{"accessTag":"identity","permissions":["case:read"]}]}
	]}`
	secondPreview, _ := previewPolicyJSON(t, router, adminToken, 2, secondPolicy)
	secondApplied := applyPolicyJSON(t, router, adminToken, 2, secondPreview.Fingerprint, secondPolicy)
	if secondApplied.Revision != 3 {
		t.Fatalf("second apply revision = %d, want 3", secondApplied.Revision)
	}
	stalePreviewResponse := postJSON(t, router, "/api/v1/access-policy/preview", adminToken, fmt.Sprintf(
		`{"expectedRevision":2,"policy":%s}`, rolePolicy,
	))
	if stalePreviewResponse.code != http.StatusOK {
		t.Fatalf("stale preview = %d: %s", stalePreviewResponse.code, stalePreviewResponse.body)
	}
	stalePreview := decodePolicyPreview(t, stalePreviewResponse.body)
	if stalePreview.Status != "stale" || stalePreview.Revision != 3 || stalePreview.ExpectedRevision != 2 {
		t.Errorf("stale preview = %+v, want stale against revision 3", stalePreview)
	}
	staleApply := postJSON(t, router, "/api/v1/access-policy/apply", adminToken, fmt.Sprintf(
		`{"expectedRevision":2,"previewFingerprint":%q,"policy":%s}`, stalePreview.Fingerprint, rolePolicy,
	))
	if staleApply.code != http.StatusConflict || !strings.Contains(string(staleApply.body), "VERSION_CONFLICT") {
		t.Errorf("stale apply = %d: %s", staleApply.code, staleApply.body)
	}
	// A fresh preview at the current revision can remove the unassigned role.
	removePreview := `{"version":1,"roles":[
		{"name":"POLICY_READER","grants":[{"accessTag":"identity","permissions":["case:read","alert:read"]}]}
	]}`
	removeStalePreview, _ := previewPolicyJSON(t, router, adminToken, 3, removePreview)
	removeApplied := applyPolicyJSON(t, router, adminToken, 3, removeStalePreview.Fingerprint, removePreview)
	if removeApplied.Revision != 4 || len(removeApplied.Policy.Roles) != 1 {
		t.Errorf("remove applied = %+v, want revision 4 with POLICY_READER only", removeApplied)
	}

	// Built-in ceilings are rejected at preview.
	ceiling := postJSON(t, router, "/api/v1/access-policy/preview", adminToken,
		`{"expectedRevision":4,"policy":{"version":1,"roles":[{"name":"READ_ONLY","grants":[{"accessTag":"identity","permissions":["case:write"]}]}]}}`)
	if ceiling.code != http.StatusBadRequest {
		t.Errorf("ceiling preview = %d, want 400: %s", ceiling.code, ceiling.body)
	}
}

func TestPolicySnapshotReadsConsistentRevisionDuringConcurrentApply(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, adminToken := apiAdmin(t, router, service)

	initial := `{"version":1,"roles":[{"name":"OLD_ROLE","grants":[{"accessTag":"identity","permissions":["case:read"]}]}]}`
	initialPreview, _ := previewPolicyJSON(t, router, adminToken, 1, initial)
	applyPolicyJSON(t, router, adminToken, 1, initialPreview.Fingerprint, initial)

	later := `{"version":1,"roles":[
		{"name":"OLD_ROLE","grants":[{"accessTag":"identity","permissions":["case:read"]}]},
		{"name":"NEW_ROLE","grants":[{"accessTag":"hr","permissions":["case:read"]}]}
	]}`
	laterPreview, _ := previewPolicyJSON(t, router, adminToken, 2, later)
	var laterPolicy access.Policy
	decodeJSONBytes(t, []byte(later), &laterPolicy)

	triggered := false
	var hookErr error
	hook := func(tx *gorm.DB) {
		if triggered || !strings.Contains(tx.Statement.SQL.String(), "access_grants") {
			return
		}
		triggered = true
		_, hookErr = access.ApplyPolicy(
			context.Background(), database, access.PolicyActor{UserID: admin.UserID},
			2, laterPreview.Fingerprint, laterPolicy,
		)
	}
	if err := database.Callback().Row().After("gorm:row").Register("test_policy_snapshot_race", hook); err != nil {
		t.Fatalf("register row hook: %v", err)
	}

	snapshot, _ := getPolicySnapshot(t, router, adminToken)
	if !triggered {
		t.Fatal("policy apply hook did not trigger during the snapshot read")
	}
	if hookErr != nil {
		t.Fatalf("concurrent ApplyPolicy: %v", hookErr)
	}
	if snapshot.ActivationPreview.Revision != snapshot.Revision {
		t.Errorf("snapshot revision = %d, activation preview revision = %d, want equal",
			snapshot.Revision, snapshot.ActivationPreview.Revision)
	}
	roleNames := make([]string, 0, len(snapshot.Policy.Roles))
	for _, role := range snapshot.Policy.Roles {
		roleNames = append(roleNames, role.Name)
	}
	switch snapshot.Revision {
	case 2:
		if !slices.Equal(roleNames, []string{"OLD_ROLE"}) || strings.Contains(snapshot.YAML, "NEW_ROLE") {
			t.Errorf("revision 2 snapshot inconsistent: roles %v, yaml %q", roleNames, snapshot.YAML)
		}
	case 3:
		if !slices.Equal(roleNames, []string{"NEW_ROLE", "OLD_ROLE"}) || !strings.Contains(snapshot.YAML, "NEW_ROLE") {
			t.Errorf("revision 3 snapshot inconsistent: roles %v, yaml %q", roleNames, snapshot.YAML)
		}
	default:
		t.Errorf("snapshot revision = %d, want 2 or 3", snapshot.Revision)
	}
}

func TestPolicyRoleAssignmentEscalationRevocationAndRollback(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, adminToken := apiAdmin(t, router, service)

	readerRole := `{"version":1,"roles":[{"name":"SCOPE_ANALYST","grants":[
		{"accessTag":"identity","permissions":["case:read","alert:read"]},
		{"accessTag":"hr","permissions":["case:read","alert:read"]}
	]}]}`
	preview, _ := previewPolicyJSON(t, router, adminToken, 1, readerRole)
	applyPolicyJSON(t, router, adminToken, 1, preview.Fingerprint, readerRole)

	apiInsertPermissionRole(t, database, "HELPDESK_ESCALATION", "role:assign", "user:read", "user:write")
	helpdesk := apiCreateUser(t, service, admin, "policy-helpdesk@example.com", "Policy Helpdesk", "HELPDESK_ESCALATION")
	const helpdeskPassword = "policy helpdesk horse battery"
	apiActivateUser(t, service, admin, helpdesk.User.ID, helpdeskPassword)
	helpdeskToken := loginTokenFor(t, router, "policy-helpdesk@example.com", helpdeskPassword)
	target := apiCreateUser(t, service, admin, "policy-target@example.com", "Policy Target")
	const targetPassword = "policy target horse battery"
	apiActivateUser(t, service, admin, target.User.ID, targetPassword)

	for _, test := range []struct {
		name string
		path string
		body string
	}{
		{"assign custom role exceeding actor grants", "/api/v1/users/" + target.User.ID + "/roles", `{"role":"SCOPE_ANALYST"}`},
		{"self-assign custom role", "/api/v1/users/" + helpdesk.User.ID + "/roles", `{"role":"SCOPE_ANALYST"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := caseRequest(router, http.MethodPost, test.path, test.body, helpdeskToken)
			if response.Code != http.StatusForbidden {
				t.Fatalf("POST %s = %d, want 403: %s", test.path, response.Code, response.Body)
			}
			assertErrorCode(t, response, "FORBIDDEN", "")
		})
	}
	storedTarget, err := service.GetUser(t.Context(), target.User.ID)
	if err != nil {
		t.Fatalf("GetUser(target): %v", err)
	}
	if len(storedTarget.Roles) != 0 {
		t.Errorf("refused escalation changed target roles: %v", storedTarget.Roles)
	}

	assigned := caseRequest(router, http.MethodPost, "/api/v1/users/"+target.User.ID+"/roles",
		`{"role":"SCOPE_ANALYST"}`, adminToken)
	if assigned.Code != http.StatusOK {
		t.Fatalf("admin assign custom role = %d: %s", assigned.Code, assigned.Body)
	}
	targetToken := loginTokenFor(t, router, "policy-target@example.com", targetPassword)
	me := get(router, "/api/v1/me", "", bearer(targetToken))
	if me.Code != http.StatusOK {
		t.Fatalf("target /me = %d: %s", me.Code, me.Body)
	}
	var meBody struct {
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	decodeJSON(t, me, &meBody)
	if !slices.Equal(meBody.Roles, []string{"SCOPE_ANALYST"}) ||
		!slices.Contains(meBody.Permissions, "case:read") ||
		!slices.Contains(meBody.Permissions, "alert:read") {
		t.Errorf("target /me = %+v, want SCOPE_ANALYST with derived read permissions", meBody)
	}

	identityAlert := insertScopedAlert(t, database, "Policy identity alert", []string{"identity"}, false, nil)
	hrAlert := insertScopedAlert(t, database, "Policy HR alert", []string{"hr"}, false, nil)
	identityCase := insertScopedCase(t, database, "Policy identity case", identityAlert)
	hrCase := insertScopedCase(t, database, "Policy HR case", hrAlert)

	// Activate the policy with a fresh preview.
	activeSnapshot, _ := getPolicySnapshot(t, router, adminToken)
	activateResponse := postJSON(t, router, "/api/v1/access-policy/activate", adminToken, fmt.Sprintf(
		`{"expectedRevision":%d,"previewFingerprint":%q,"confirmAccessLoss":true,"confirmWritersUpgraded":true}`,
		activeSnapshot.Revision, activeSnapshot.ActivationPreview.Fingerprint,
	))
	if activateResponse.code != http.StatusOK {
		t.Fatalf("activate = %d: %s", activateResponse.code, activateResponse.body)
	}
	active := decodePolicySnapshot(t, activateResponse.body)
	if active.State != "ACTIVE" {
		t.Fatalf("activated state = %s, want ACTIVE", active.State)
	}

	// Existing session sees both tags before revocation.
	listBefore := scopedDecodeList(t, router, "/api/v1/cases?limit=50", targetToken)
	if ids := scopedListCaseIDs(t, listBefore); !slices.Equal(ids, scopedSorted(identityCase.ID, hrCase.ID)) {
		t.Fatalf("target cases before revocation = %v, want identity and hr", ids)
	}
	if detail := get(router, "/api/v1/cases/"+identityCase.ID, "", bearer(targetToken)); detail.Code != http.StatusOK {
		t.Fatalf("target identity detail before revocation = %d: %s", detail.Code, detail.Body)
	}

	// Admin policy apply removes identity grants while the target session stays alive.
	hrOnly := `{"version":1,"roles":[{"name":"SCOPE_ANALYST","grants":[
		{"accessTag":"hr","permissions":["case:read","alert:read"]}
	]}]}`
	revokePreview, _ := previewPolicyJSON(t, router, adminToken, active.Revision, hrOnly)
	if len(revokePreview.AffectedAccounts) != 1 || revokePreview.AffectedAccounts[0].UserID != target.User.ID ||
		len(revokePreview.AffectedAccounts[0].RemovedGrants) != 2 {
		t.Errorf("revocation impact = %+v, want target with two removed grants", revokePreview.AffectedAccounts)
	}
	revoked := applyPolicyJSON(t, router, adminToken, active.Revision, revokePreview.Fingerprint, hrOnly)
	if revoked.State != "ACTIVE" || revoked.Revision != active.Revision+1 {
		t.Errorf("revoked policy snapshot = %+v, want ACTIVE next revision", revoked)
	}
	// Roles managed outside the policy keep their global permissions and grants.
	helpdeskMe := get(router, "/api/v1/me", "", bearer(helpdeskToken))
	if helpdeskMe.Code != http.StatusOK {
		t.Fatalf("helpdesk /me after policy change = %d: %s", helpdeskMe.Code, helpdeskMe.Body)
	}
	var helpdeskProfile struct {
		Permissions []string `json:"permissions"`
	}
	decodeJSON(t, helpdeskMe, &helpdeskProfile)
	if !slices.Contains(helpdeskProfile.Permissions, "role:assign") {
		t.Errorf("helpdesk permissions after policy change = %v, want role:assign preserved", helpdeskProfile.Permissions)
	}

	// Same session token still authenticates, but scoped reads change immediately.
	listAfter := scopedDecodeList(t, router, "/api/v1/cases?limit=50", targetToken)
	if ids := scopedListCaseIDs(t, listAfter); !slices.Equal(ids, scopedSorted(hrCase.ID)) {
		t.Errorf("target cases after revocation = %v, want only hr case", ids)
	}
	if detail := get(router, "/api/v1/cases/"+identityCase.ID, "", bearer(targetToken)); detail.Code != http.StatusNotFound {
		t.Errorf("target identity detail after revocation = %d, want 404: %s", detail.Code, detail.Body)
	}
	counts := get(router, "/api/v1/cases/counts", "", bearer(targetToken))
	if counts.Code != http.StatusOK {
		t.Fatalf("target counts after revocation = %d: %s", counts.Code, counts.Body)
	}
	var countsBody struct {
		Status struct {
			Open int64 `json:"OPEN"`
			All  int64 `json:"ALL"`
		} `json:"status"`
	}
	decodeJSON(t, counts, &countsBody)
	if countsBody.Status.Open != 1 || countsBody.Status.All != 1 {
		t.Errorf("target counts after revocation = %+v, want only hr case", countsBody.Status)
	}

	// Removing an assigned custom role is rejected over HTTP.
	removeRole := `{"version":1,"roles":[]}`
	removeResponse := postJSON(t, router, "/api/v1/access-policy/preview", adminToken, fmt.Sprintf(
		`{"expectedRevision":%d,"policy":%s}`, revoked.Revision, removeRole,
	))
	if removeResponse.code != http.StatusConflict || !strings.Contains(string(removeResponse.body), "STATE_CONFLICT") {
		t.Errorf("preview removing assigned role = %d: %s", removeResponse.code, removeResponse.body)
	}
	beforeRollback, _ := getPolicySnapshot(t, router, adminToken)
	if err := database.Exec(`
		CREATE FUNCTION fail_policy_api_audit() RETURNS trigger AS $$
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
		CREATE TRIGGER fail_policy_api_audit_trigger BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_policy_api_audit()`).Error; err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}
	rollbackPolicy := `{"version":1,"roles":[
		{"name":"SCOPE_ANALYST","grants":[{"accessTag":"hr","permissions":["case:read","alert:read"]}]},
		{"name":"AUDIT_FAIL_ROLE","grants":[{"accessTag":"identity","permissions":["case:read"]}]}
	]}`
	rollbackPreview, _ := previewPolicyJSON(t, router, adminToken, beforeRollback.Revision, rollbackPolicy)
	rollbackResponse := postJSON(t, router, "/api/v1/access-policy/apply", adminToken, fmt.Sprintf(
		`{"expectedRevision":%d,"previewFingerprint":%q,"policy":%s}`,
		beforeRollback.Revision, rollbackPreview.Fingerprint, rollbackPolicy,
	))
	if rollbackResponse.code != http.StatusServiceUnavailable {
		t.Errorf("apply with audit failure = %d, want 503: %s", rollbackResponse.code, rollbackResponse.body)
	}
	if !strings.Contains(string(rollbackResponse.body), "AUDIT_UNAVAILABLE") {
		t.Errorf("audit failure body = %s, want AUDIT_UNAVAILABLE", rollbackResponse.body)
	}
	afterRollback, _ := getPolicySnapshot(t, router, adminToken)
	if afterRollback.Revision != beforeRollback.Revision || len(afterRollback.Policy.Roles) != 1 {
		t.Errorf("policy after audit failure = %+v, want unchanged revision and single role", afterRollback)
	}
	var auditFailRoles int64
	if err := database.Raw(
		"SELECT count(*) FROM roles WHERE name = 'AUDIT_FAIL_ROLE'").Scan(&auditFailRoles).Error; err != nil {
		t.Fatalf("count rolled back role: %v", err)
	}
	if auditFailRoles != 0 {
		t.Error("audit failure left AUDIT_FAIL_ROLE behind")
	}
}

func TestPolicyActivationPreviewAndHistoricalMappingsOverHTTP(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, adminToken := apiAdmin(t, router, service)
	reader := apiCreateUser(t, service, admin, "policy-preview-reader@example.com", "Preview Reader", "READ_ONLY")
	apiActivateUser(t, service, admin, reader.User.ID, "preview reader horse battery")

	legacyAlert := insertScopedAlert(t, database, "Legacy policy alert", nil, true, nil)
	_ = insertScopedCase(t, database, "Legacy policy case", legacyAlert)
	identityAlert := insertScopedAlert(t, database, "Classified policy alert", []string{"identity"}, false, nil)
	_ = insertScopedCase(t, database, "Classified policy case", identityAlert)

	policy := `{"version":1,"roles":[{"name":"IDENTITY_READER","grants":[
		{"accessTag":"identity","permissions":["case:read","alert:read"]}
	]}]}`
	preview, _ := previewPolicyJSON(t, router, adminToken, 1, policy)
	applyPolicyJSON(t, router, adminToken, 1, preview.Fingerprint, policy)

	snapshot, _ := getPolicySnapshot(t, router, adminToken)
	activation := snapshot.ActivationPreview
	if activation.Revision != snapshot.Revision || activation.Fingerprint == "" {
		t.Errorf("activation preview = %+v, want revision %d fingerprint", activation, snapshot.Revision)
	}
	if activation.UnresolvedAlerts != 1 || activation.UnresolvedCases != 1 {
		t.Errorf("unresolved = %d alerts, %d cases; want 1 and 1",
			activation.UnresolvedAlerts, activation.UnresolvedCases)
	}
	if len(activation.Inventory.Alerts) != 2 || len(activation.Inventory.Cases) != 2 {
		t.Errorf("inventory = %+v, want classified and legacy entries", activation.Inventory)
	}
	foundUnclassified := false
	for _, entry := range activation.Inventory.Alerts {
		if entry.Classification != "CLASSIFIED" {
			foundUnclassified = true
			if entry.DetectionID == "" || entry.DetectionVersion == "" || entry.Tags == nil {
				t.Errorf("unresolved alert inventory entry = %+v", entry)
			}
		}
	}
	if !foundUnclassified {
		t.Error("activation preview lacks the unclassified alert inventory")
	}
	foundAffected := false
	for _, account := range activation.AffectedAccounts {
		if account.UserID == reader.User.ID {
			foundAffected = true
			if account.DisplayName != "Preview Reader" || !slices.Contains(account.Roles, "READ_ONLY") ||
				!slices.Contains(account.DeniedActions, "case:read") ||
				!slices.Contains(account.DeniedActions, "alert:read") {
				t.Errorf("affected account = %+v", account)
			}
		}
	}
	if !foundAffected {
		t.Errorf("activation preview affected accounts lacks reader: %+v", activation.AffectedAccounts)
	}

	stateBefore, _ := getPolicySnapshot(t, router, adminToken)
	var auditBefore int64
	if err := database.Raw("SELECT count(*) FROM audit_events").Scan(&auditBefore).Error; err != nil {
		t.Fatalf("count audit before mapping preview: %v", err)
	}
	mappingResponse := postJSON(t, router, "/api/v1/access-policy/historical-mappings/preview", adminToken, fmt.Sprintf(
		`{"rules":[{"detectionId":%q,"detectionVersion":"1.0.0","accessTags":["identity","hr"]}]}`,
		"brute-force",
	))
	if mappingResponse.code != http.StatusOK {
		t.Fatalf("historical mapping preview = %d: %s", mappingResponse.code, mappingResponse.body)
	}
	var mappingBody struct {
		Revision int64 `json:"revision"`
		Rules    []struct {
			DetectionID      string   `json:"detectionId"`
			DetectionVersion string   `json:"detectionVersion"`
			AccessTags       []string `json:"accessTags"`
			UnresolvedAlerts int64    `json:"unresolvedAlerts"`
			UnresolvedCases  int64    `json:"unresolvedCases"`
		} `json:"rules"`
		UncoveredAlerts          int64 `json:"uncoveredAlerts"`
		ResolvableCases          int64 `json:"resolvableCases"`
		RemainingUnresolvedCases int64 `json:"remainingUnresolvedCases"`
	}
	decodeJSONBytes(t, mappingResponse.body, &mappingBody)
	if mappingBody.Revision != stateBefore.Revision || len(mappingBody.Rules) != 1 ||
		mappingBody.Rules[0].UnresolvedAlerts != 1 || mappingBody.Rules[0].UnresolvedCases != 1 ||
		!slices.Equal(mappingBody.Rules[0].AccessTags, []string{"hr", "identity"}) ||
		mappingBody.UncoveredAlerts != 0 || mappingBody.ResolvableCases != 1 ||
		mappingBody.RemainingUnresolvedCases != 0 {
		t.Errorf("mapping preview = %+v, want one resolved legacy alert/case without writing", mappingBody)
	}
	stateAfter, _ := getPolicySnapshot(t, router, adminToken)
	var auditAfter int64
	if err := database.Raw("SELECT count(*) FROM audit_events").Scan(&auditAfter).Error; err != nil {
		t.Fatalf("count audit after mapping preview: %v", err)
	}
	if stateAfter.Revision != stateBefore.Revision || auditAfter != auditBefore {
		t.Errorf("mapping preview wrote state: revision %d->%d audit %d->%d",
			stateBefore.Revision, stateAfter.Revision, auditBefore, auditAfter)
	}
	for _, test := range []struct {
		name string
		body string
	}{
		{"invalid mapping version", `{"rules":[{"detectionId":"brute-force","detectionVersion":"1.0","accessTags":["identity"]}]}`},
		{"empty tags", `{"rules":[{"detectionId":"brute-force","detectionVersion":"1.0.0","accessTags":[]}]}`},
		{"duplicate rules", `{"rules":[{"detectionId":"brute-force","detectionVersion":"1.0.0","accessTags":["identity"]},{"detectionId":"brute-force","detectionVersion":"1.0.0","accessTags":["hr"]}]}`},
		{"missing rules", `{}`},
		{"unknown field", `{"rules":[],"extra":true}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := caseRequest(router, http.MethodPost,
				"/api/v1/access-policy/historical-mappings/preview", test.body, adminToken)
			if response.Code != http.StatusBadRequest {
				t.Errorf("mapping preview %s = %d, want 400: %s", test.name, response.Code, response.Body)
			}
		})
	}

	latest, _ := getPolicySnapshot(t, router, adminToken)
	for _, test := range []struct {
		name string
		body string
		code int
		text string
	}{
		{"missing confirmations", fmt.Sprintf(`{"expectedRevision":%d,"previewFingerprint":%q,"confirmAccessLoss":true,"confirmWritersUpgraded":false}`,
			latest.Revision, latest.ActivationPreview.Fingerprint), http.StatusBadRequest, "VALIDATION_ERROR"},
		{"stale fingerprint", fmt.Sprintf(`{"expectedRevision":%d,"previewFingerprint":"wrong","confirmAccessLoss":true,"confirmWritersUpgraded":true}`,
			latest.Revision), http.StatusConflict, "VERSION_CONFLICT"},
		{"stale revision", fmt.Sprintf(`{"expectedRevision":%d,"previewFingerprint":%q,"confirmAccessLoss":true,"confirmWritersUpgraded":true}`,
			latest.Revision-1, latest.ActivationPreview.Fingerprint), http.StatusConflict, "VERSION_CONFLICT"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := caseRequest(router, http.MethodPost, "/api/v1/access-policy/activate", test.body, adminToken)
			if response.Code != test.code || !strings.Contains(response.Body.String(), test.text) {
				t.Errorf("activate %s = %d: %s", test.name, response.Code, response.Body)
			}
		})
	}

	// Audit failure rolls activation back and reports 503.
	if err := database.Exec(`
		CREATE FUNCTION fail_policy_activation_api() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = 'simple_siem.access.policy_activated' THEN
				RAISE EXCEPTION 'activation audit unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create activation audit failure function: %v", err)
	}
	if err := database.Exec(`
		CREATE TRIGGER fail_policy_activation_api_trigger BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_policy_activation_api()`).Error; err != nil {
		t.Fatalf("create activation audit failure trigger: %v", err)
	}
	activationBody := fmt.Sprintf(
		`{"expectedRevision":%d,"previewFingerprint":%q,"confirmAccessLoss":true,"confirmWritersUpgraded":true}`,
		latest.Revision, latest.ActivationPreview.Fingerprint,
	)
	failedActivation := caseRequest(router, http.MethodPost, "/api/v1/access-policy/activate", activationBody, adminToken)
	if failedActivation.Code != http.StatusServiceUnavailable ||
		!strings.Contains(failedActivation.Body.String(), "AUDIT_UNAVAILABLE") {
		t.Errorf("activation with audit failure = %d: %s", failedActivation.Code, failedActivation.Body)
	}
	stillPreview, _ := getPolicySnapshot(t, router, adminToken)
	if stillPreview.State != "PREVIEW" || stillPreview.Revision != latest.Revision {
		t.Errorf("policy after failed activation = %+v, want unchanged PREVIEW", stillPreview)
	}
	if err := database.Exec("DROP TRIGGER fail_policy_activation_api_trigger ON audit_events").Error; err != nil {
		t.Fatalf("drop activation audit failure trigger: %v", err)
	}
	activatedResponse := postJSON(t, router, "/api/v1/access-policy/activate", adminToken, activationBody)
	if activatedResponse.code != http.StatusOK {
		t.Fatalf("activate = %d: %s", activatedResponse.code, activatedResponse.body)
	}
	activated := decodePolicySnapshot(t, activatedResponse.body)
	if activated.State != "ACTIVE" || activated.ActivatedAt == nil || activated.ActivatedBy == nil ||
		activated.ActivationFingerprint == nil || activated.Revision != latest.Revision+1 {
		t.Errorf("activated snapshot = %+v", activated)
	}
	again := postJSON(t, router, "/api/v1/access-policy/activate", adminToken, activationBody)
	if again.code != http.StatusConflict || !strings.Contains(string(again.body), "STATE_CONFLICT") {
		t.Errorf("second activation = %d: %s", again.code, again.body)
	}
}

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

type historicalMappingPreviewBody struct {
	State       string `json:"state"`
	Revision    int64  `json:"revision"`
	Fingerprint string `json:"fingerprint"`
	Rules       []struct {
		DetectionID      string   `json:"detectionId"`
		DetectionVersion string   `json:"detectionVersion"`
		AccessTags       []string `json:"accessTags"`
		UnresolvedAlerts int64    `json:"unresolvedAlerts"`
		UnresolvedCases  int64    `json:"unresolvedCases"`
		ExcludedAlerts   int64    `json:"excludedAlerts"`
	} `json:"rules"`
	UncoveredAlerts          int64 `json:"uncoveredAlerts"`
	ResolvableCases          int64 `json:"resolvableCases"`
	RemainingUnresolvedCases int64 `json:"remainingUnresolvedCases"`
}

type historicalMappingApplyBody struct {
	Replayed         bool  `json:"replayed"`
	ClassifiedAlerts int64 `json:"classifiedAlerts"`
	Rules            []struct {
		DetectionID      string   `json:"detectionId"`
		DetectionVersion string   `json:"detectionVersion"`
		AccessTags       []string `json:"accessTags"`
		ClassifiedAlerts int64    `json:"classifiedAlerts"`
	} `json:"rules"`
	Snapshot policySnapshotBody `json:"snapshot"`
}

type mappingAlertFixture struct {
	Title            string
	DetectionID      string
	DetectionVersion string
	Classification   string
	Tags             []string
	Legacy           bool
}

type mappingAlertSnapshot struct {
	Classification string
	Tags           []string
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

func insertMappingAlert(t *testing.T, database *gorm.DB, seed mappingAlertFixture) string {
	t.Helper()
	classification := seed.Classification
	if classification == "" {
		classification = "UNCLASSIFIED"
	}
	tags := seed.Tags
	if tags == nil {
		tags = []string{}
	}
	if len(tags) > 0 {
		normalized, err := access.NormalizeTags(tags)
		if err != nil {
			t.Fatalf("normalize mapping fixture tags %v: %v", tags, err)
		}
		tags = normalized
	}
	encodedTags, err := json.Marshal(tags)
	if err != nil {
		t.Fatalf("encode mapping fixture tags: %v", err)
	}
	const subject = `{"time":1778493660000,"class_uid":3002,"category_uid":3,"activity_id":1,"type_uid":300201,"severity_id":1,"metadata":{"version":"1.9.0","product":{"vendor_name":"test","name":"test"}},"user":{"name":"alice"},"dst_endpoint":{"hostname":"web01"}}`
	var alertID string
	err = database.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, first_event_at,
		                    last_event_at, evidence_count, occurrence_count, access_classification,
		                    access_tags, access_legacy_snapshot)
		VALUES (?, ?, gen_random_uuid()::text, 1, '{}'::jsonb, ?::jsonb, ?, 'HIGH', 'OPEN',
		        now() - interval '20 minutes', now() - interval '10 minutes', 1, 1, ?, ?::jsonb, ?)
		RETURNING id::text AS id`,
		seed.DetectionID, seed.DetectionVersion, subject, seed.Title, classification,
		string(encodedTags), seed.Legacy,
	).Scan(&alertID).Error
	if err != nil {
		t.Fatalf("insert mapping fixture alert %q: %v", seed.Title, err)
	}
	return alertID
}

func readMappingAlert(t *testing.T, database *gorm.DB, alertID string) mappingAlertSnapshot {
	t.Helper()
	var row struct {
		Classification string `gorm:"column:access_classification"`
		Tags           string `gorm:"column:access_tags"`
	}
	if err := database.Raw(`
		SELECT access_classification, access_tags::text AS access_tags
		FROM alerts WHERE id = ?`, alertID).Scan(&row).Error; err != nil {
		t.Fatalf("read mapping alert %s: %v", alertID, err)
	}
	var tags []string
	if err := json.Unmarshal([]byte(row.Tags), &tags); err != nil {
		t.Fatalf("decode mapping alert %s tags %q: %v", alertID, row.Tags, err)
	}
	return mappingAlertSnapshot{Classification: row.Classification, Tags: tags}
}

func countTableRows(t *testing.T, database *gorm.DB, table string) int64 {
	t.Helper()
	var count int64
	if err := database.Raw("SELECT count(*) FROM " + table).Scan(&count).Error; err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

func countHistoricalMappingAuditEvents(t *testing.T, database *gorm.DB) int64 {
	t.Helper()
	var count int64
	if err := database.Raw(`
		SELECT count(*) FROM audit_events
		WHERE event_name = 'simple_siem.access.historical_mapping_classified'`).Scan(&count).Error; err != nil {
		t.Fatalf("count historical mapping audit events: %v", err)
	}
	return count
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
		{"analyst mapping apply", http.MethodPost, "/api/v1/access-policy/historical-mappings/apply", `{"expectedRevision":1,"previewFingerprint":"x","rules":[],"confirmClassification":true}`},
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

	legacyAlert := insertMappingAlert(t, database, mappingAlertFixture{
		Title: "Legacy policy alert", DetectionID: "brute-force",
		DetectionVersion: "1.0.0", Legacy: true,
	})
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
	var mappingBody historicalMappingPreviewBody
	decodeJSONBytes(t, mappingResponse.body, &mappingBody)
	if mappingBody.State != "PREVIEW" || mappingBody.Revision != stateBefore.Revision ||
		mappingBody.Fingerprint == "" || len(mappingBody.Rules) != 1 ||
		mappingBody.Rules[0].UnresolvedAlerts != 1 || mappingBody.Rules[0].UnresolvedCases != 1 ||
		mappingBody.Rules[0].ExcludedAlerts != 0 ||
		!slices.Equal(mappingBody.Rules[0].AccessTags, []string{"hr", "identity"}) ||
		mappingBody.UncoveredAlerts != 0 || mappingBody.ResolvableCases != 1 ||
		mappingBody.RemainingUnresolvedCases != 0 {
		t.Errorf("mapping preview = %+v, want bound one resolved legacy alert/case without writing", mappingBody)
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

func TestHistoricalMappingApplyHTTPFlowStaleReplayRollbackAndActivation(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, adminToken := apiAdmin(t, router, service)

	histAlert := insertMappingAlert(t, database, mappingAlertFixture{
		Title: "Historical mapping alert", DetectionID: "det-hist",
		DetectionVersion: "1.0.0", Legacy: true,
	})
	_ = insertScopedCase(t, database, "Historical mapping case", histAlert)
	newAlert := insertMappingAlert(t, database, mappingAlertFixture{
		Title: "New unclassified alert", DetectionID: "det-hist",
		DetectionVersion: "1.0.0",
	})
	taggedAlert := insertMappingAlert(t, database, mappingAlertFixture{
		Title: "Tagged legacy alert", DetectionID: "det-hist",
		DetectionVersion: "1.0.0", Tags: []string{"identity"}, Legacy: true,
	})
	invalidAlert := insertMappingAlert(t, database, mappingAlertFixture{
		Title: "Invalid legacy alert", DetectionID: "det-hist",
		DetectionVersion: "1.0.0", Classification: "INVALID", Legacy: true,
	})
	malformedAlert := insertMappingAlert(t, database, mappingAlertFixture{
		Title: "Malformed legacy alert", DetectionID: "Bad ID",
		DetectionVersion: "1.0", Legacy: true,
	})
	rollbackAlert := insertMappingAlert(t, database, mappingAlertFixture{
		Title: "Rollback mapping alert", DetectionID: "det-rollback",
		DetectionVersion: "1.0.0", Legacy: true,
	})
	_ = insertScopedCase(t, database, "Rollback mapping case", rollbackAlert)

	const rolePolicy = `{"version":1,"roles":[{"name":"MAPPING_READER","grants":[
		{"accessTag":"identity","permissions":["case:read","alert:read"]}]}]}`
	rolePreview, _ := previewPolicyJSON(t, router, adminToken, 1, rolePolicy)
	applyPolicyJSON(t, router, adminToken, 1, rolePreview.Fingerprint, rolePolicy)
	const detHistRules = `[{"detectionId":"det-hist","detectionVersion":"1.0.0","accessTags":["identity","hr"]}]`
	previewResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/preview", adminToken,
		`{"rules":`+detHistRules+`}`)
	if previewResponse.code != http.StatusOK {
		t.Fatalf("mapping preview = %d: %s", previewResponse.code, previewResponse.body)
	}
	var mappingPreview historicalMappingPreviewBody
	decodeJSONBytes(t, previewResponse.body, &mappingPreview)
	if mappingPreview.State != "PREVIEW" || mappingPreview.Revision != 2 ||
		mappingPreview.Fingerprint == "" || len(mappingPreview.Rules) != 1 ||
		mappingPreview.Rules[0].UnresolvedAlerts != 1 ||
		mappingPreview.Rules[0].UnresolvedCases != 1 ||
		mappingPreview.Rules[0].ExcludedAlerts != 3 ||
		!slices.Equal(mappingPreview.Rules[0].AccessTags, []string{"hr", "identity"}) ||
		mappingPreview.UncoveredAlerts != 5 || mappingPreview.ResolvableCases != 1 ||
		mappingPreview.RemainingUnresolvedCases != 1 {
		t.Fatalf("mapping preview = %+v, want bound rev2 with one eligible and three excluded alerts", mappingPreview)
	}
	if snapshot := readMappingAlert(t, database, histAlert); snapshot.Classification != "UNCLASSIFIED" || len(snapshot.Tags) != 0 {
		t.Errorf("preview rewrote historical alert = %+v", snapshot)
	}
	if auditCount := countHistoricalMappingAuditEvents(t, database); auditCount != 0 {
		t.Errorf("preview wrote %d mapping audit events", auditCount)
	}
	if count := countTableRows(t, database, "access_historical_mapping_applications"); count != 0 {
		t.Errorf("preview wrote %d mapping applications", count)
	}

	for _, test := range []struct {
		name string
		body string
	}{
		{"missing rules", `{}`},
		{"missing access tags", `{"rules":[{"detectionId":"det-hist","detectionVersion":"1.0.0"}]}`},
		{"invalid version", `{"rules":[{"detectionId":"det-hist","detectionVersion":"1.0","accessTags":["identity"]}]}`},
		{"invalid tag", `{"rules":[{"detectionId":"det-hist","detectionVersion":"1.0.0","accessTags":["Identity"]}]}`},
		{"duplicate rules", `{"rules":[{"detectionId":"det-hist","detectionVersion":"1.0.0","accessTags":["identity"]},{"detectionId":"det-hist","detectionVersion":"1.0.0","accessTags":["hr"]}]}`},
		{"unknown field", `{"rules":[],"extra":true}`},
	} {
		t.Run("preview "+test.name, func(t *testing.T) {
			response := postJSON(t, router,
				"/api/v1/access-policy/historical-mappings/preview", adminToken, test.body)
			if response.code != http.StatusBadRequest ||
				!strings.Contains(string(response.body), "VALIDATION_ERROR") {
				t.Errorf("mapping preview %s = %d: %s", test.name, response.code, response.body)
			}
		})
	}
	for _, test := range []struct {
		name string
		body string
	}{
		{"missing confirmation", fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"rules":%s}`, mappingPreview.Fingerprint, detHistRules)},
		{"false confirmation", fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"rules":%s,"confirmClassification":false}`, mappingPreview.Fingerprint, detHistRules)},
		{"missing rules", fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"confirmClassification":true}`, mappingPreview.Fingerprint)},
		{"invalid tags", fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"rules":[{"detectionId":"det-hist","detectionVersion":"1.0.0","accessTags":["Identity"]}],"confirmClassification":true}`, mappingPreview.Fingerprint)},
		{"duplicate rules", fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"rules":[{"detectionId":"det-hist","detectionVersion":"1.0.0","accessTags":["identity"]},{"detectionId":"det-hist","detectionVersion":"1.0.0","accessTags":["hr"]}],"confirmClassification":true}`, mappingPreview.Fingerprint)},
		{"missing expected revision", fmt.Sprintf(
			`{"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`, mappingPreview.Fingerprint, detHistRules)},
		{"zero expected revision", fmt.Sprintf(
			`{"expectedRevision":0,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`, mappingPreview.Fingerprint, detHistRules)},
		{"missing fingerprint", fmt.Sprintf(
			`{"expectedRevision":2,"rules":%s,"confirmClassification":true}`, detHistRules)},
		{"unknown field", fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"rules":%s,"confirmClassification":true,"extra":true}`, mappingPreview.Fingerprint, detHistRules)},
	} {
		t.Run("apply "+test.name, func(t *testing.T) {
			response := postJSON(t, router,
				"/api/v1/access-policy/historical-mappings/apply", adminToken, test.body)
			if response.code != http.StatusBadRequest ||
				!strings.Contains(string(response.body), "VALIDATION_ERROR") {
				t.Errorf("mapping apply %s = %d: %s", test.name, response.code, response.body)
			}
		})
	}
	if count := countTableRows(t, database, "access_historical_mapping_applications"); count != 0 {
		t.Errorf("invalid apply wrote %d mapping applications", count)
	}
	if snapshot := readMappingAlert(t, database, histAlert); snapshot.Classification != "UNCLASSIFIED" {
		t.Errorf("invalid apply changed historical alert = %+v", snapshot)
	}

	const secondPolicy = `{"version":1,"roles":[
		{"name":"MAPPING_READER","grants":[{"accessTag":"identity","permissions":["case:read","alert:read"]}]},
		{"name":"MAPPING_REVIEWER","grants":[]}
	]}`
	secondPreview, _ := previewPolicyJSON(t, router, adminToken, 2, secondPolicy)
	applyPolicyJSON(t, router, adminToken, 2, secondPreview.Fingerprint, secondPolicy)
	staleRevisionResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			mappingPreview.Fingerprint, detHistRules))
	if staleRevisionResponse.code != http.StatusConflict ||
		!strings.Contains(string(staleRevisionResponse.body), "VERSION_CONFLICT") {
		t.Errorf("apply after policy revision change = %d: %s",
			staleRevisionResponse.code, staleRevisionResponse.body)
	}
	if snapshot := readMappingAlert(t, database, histAlert); snapshot.Classification != "UNCLASSIFIED" {
		t.Errorf("stale revision apply changed historical alert = %+v", snapshot)
	}

	freshPreviewResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/preview", adminToken,
		`{"rules":`+detHistRules+`}`)
	if freshPreviewResponse.code != http.StatusOK {
		t.Fatalf("fresh mapping preview = %d: %s", freshPreviewResponse.code, freshPreviewResponse.body)
	}
	var currentPreview historicalMappingPreviewBody
	decodeJSONBytes(t, freshPreviewResponse.body, &currentPreview)
	if currentPreview.Revision != 3 || currentPreview.Fingerprint == "" ||
		currentPreview.Fingerprint == mappingPreview.Fingerprint {
		t.Fatalf("fresh mapping preview = %+v, want new fingerprint at revision 3", currentPreview)
	}
	wrongFingerprint := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":3,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			strings.Repeat("a", 64), detHistRules))
	if wrongFingerprint.code != http.StatusConflict ||
		!strings.Contains(string(wrongFingerprint.body), "VERSION_CONFLICT") {
		t.Errorf("apply with wrong fingerprint = %d: %s", wrongFingerprint.code, wrongFingerprint.body)
	}
	wrongRevision := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":2,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			currentPreview.Fingerprint, detHistRules))
	if wrongRevision.code != http.StatusConflict ||
		!strings.Contains(string(wrongRevision.body), "VERSION_CONFLICT") {
		t.Errorf("apply with wrong revision = %d: %s", wrongRevision.code, wrongRevision.body)
	}
	if err := database.Exec(
		"UPDATE alerts SET version = version + 1 WHERE id = ?", histAlert).Error; err != nil {
		t.Fatalf("change mapping target version: %v", err)
	}
	changedTarget := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":3,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			currentPreview.Fingerprint, detHistRules))
	if changedTarget.code != http.StatusConflict ||
		!strings.Contains(string(changedTarget.body), "VERSION_CONFLICT") {
		t.Errorf("apply after target change = %d: %s", changedTarget.code, changedTarget.body)
	}
	if snapshot := readMappingAlert(t, database, histAlert); snapshot.Classification != "UNCLASSIFIED" {
		t.Errorf("changed-target apply changed historical alert = %+v", snapshot)
	}
	changedPreviewResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/preview", adminToken,
		`{"rules":`+detHistRules+`}`)
	if changedPreviewResponse.code != http.StatusOK {
		t.Fatalf("changed-target mapping preview = %d: %s", changedPreviewResponse.code, changedPreviewResponse.body)
	}
	previousFingerprint := currentPreview.Fingerprint
	decodeJSONBytes(t, changedPreviewResponse.body, &currentPreview)
	if currentPreview.Fingerprint == previousFingerprint {
		t.Errorf("mapping preview fingerprint did not change after target version update")
	}

	const rollbackRules = `[{"detectionId":"det-rollback","detectionVersion":"1.0.0","accessTags":["identity"]}]`
	rollbackPreviewResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/preview", adminToken,
		`{"rules":`+rollbackRules+`}`)
	if rollbackPreviewResponse.code != http.StatusOK {
		t.Fatalf("rollback mapping preview = %d: %s", rollbackPreviewResponse.code, rollbackPreviewResponse.body)
	}
	var rollbackPreview historicalMappingPreviewBody
	decodeJSONBytes(t, rollbackPreviewResponse.body, &rollbackPreview)
	if rollbackPreview.Rules[0].UnresolvedAlerts != 1 {
		t.Fatalf("rollback mapping preview = %+v, want one eligible alert", rollbackPreview)
	}
	if err := database.Exec(`
		CREATE FUNCTION fail_historical_mapping_api() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = 'simple_siem.access.historical_mapping_classified' THEN
				RAISE EXCEPTION 'mapping audit unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create historical mapping audit failure function: %v", err)
	}
	if err := database.Exec(`
		CREATE TRIGGER fail_historical_mapping_api_trigger BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_historical_mapping_api()`).Error; err != nil {
		t.Fatalf("create historical mapping audit failure trigger: %v", err)
	}
	failedApply := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":3,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			rollbackPreview.Fingerprint, rollbackRules))
	if failedApply.code != http.StatusServiceUnavailable ||
		!strings.Contains(string(failedApply.body), "AUDIT_UNAVAILABLE") {
		t.Errorf("mapping apply with audit failure = %d: %s", failedApply.code, failedApply.body)
	}
	if snapshot := readMappingAlert(t, database, rollbackAlert); snapshot.Classification != "UNCLASSIFIED" || len(snapshot.Tags) != 0 {
		t.Errorf("audit failure left alert changed = %+v", snapshot)
	}
	if count := countTableRows(t, database, "access_historical_mapping_applications"); count != 0 {
		t.Errorf("audit failure left %d mapping applications", count)
	}
	if count := countTableRows(t, database, "access_historical_mapping_targets"); count != 0 {
		t.Errorf("audit failure left %d mapping targets", count)
	}
	if count := countHistoricalMappingAuditEvents(t, database); count != 0 {
		t.Errorf("audit failure left %d mapping audit events", count)
	}
	if err := database.Exec("DROP TRIGGER fail_historical_mapping_api_trigger ON audit_events").Error; err != nil {
		t.Fatalf("drop historical mapping audit failure trigger: %v", err)
	}

	beforeApply, _ := getPolicySnapshot(t, router, adminToken)
	grantsBefore := countTableRows(t, database, "access_grants")
	applyBody := fmt.Sprintf(
		`{"expectedRevision":3,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
		currentPreview.Fingerprint, detHistRules)
	applyResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, applyBody)
	if applyResponse.code != http.StatusOK {
		t.Fatalf("mapping apply = %d: %s", applyResponse.code, applyResponse.body)
	}
	assertNoStoreForBody(t, applyResponse.header)
	var applied historicalMappingApplyBody
	decodeJSONBytes(t, applyResponse.body, &applied)
	if applied.Replayed || applied.ClassifiedAlerts != 1 || len(applied.Rules) != 1 ||
		applied.Rules[0].DetectionID != "det-hist" ||
		applied.Rules[0].DetectionVersion != "1.0.0" ||
		!slices.Equal(applied.Rules[0].AccessTags, []string{"hr", "identity"}) ||
		applied.Rules[0].ClassifiedAlerts != 1 {
		t.Errorf("mapping apply result = %+v, want one classified alert with canonical tags", applied)
	}
	if applied.Snapshot.State != "PREVIEW" || applied.Snapshot.Revision != 3 ||
		len(applied.Snapshot.Policy.Roles) != 2 ||
		applied.Snapshot.ActivationPreview.UnresolvedAlerts != beforeApply.ActivationPreview.UnresolvedAlerts-1 ||
		applied.Snapshot.ActivationPreview.UnresolvedCases != beforeApply.ActivationPreview.UnresolvedCases-1 ||
		applied.Snapshot.ActivationPreview.Fingerprint == beforeApply.ActivationPreview.Fingerprint {
		t.Errorf("mapping apply snapshot = %+v, want refreshed PREVIEW activation preview without revision change", applied.Snapshot)
	}
	if countTableRows(t, database, "access_grants") != grantsBefore {
		t.Error("mapping apply changed access grants")
	}
	classified := readMappingAlert(t, database, histAlert)
	if classified.Classification != "CLASSIFIED" || !slices.Equal(classified.Tags, []string{"hr", "identity"}) {
		t.Errorf("historical alert after apply = %+v, want CLASSIFIED [hr identity]", classified)
	}
	for _, unchanged := range []struct {
		name string
		id   string
		want mappingAlertSnapshot
	}{
		{"new unclassified", newAlert, mappingAlertSnapshot{Classification: "UNCLASSIFIED", Tags: []string{}}},
		{"tagged legacy", taggedAlert, mappingAlertSnapshot{Classification: "UNCLASSIFIED", Tags: []string{"identity"}}},
		{"invalid legacy", invalidAlert, mappingAlertSnapshot{Classification: "INVALID", Tags: []string{}}},
		{"malformed legacy", malformedAlert, mappingAlertSnapshot{Classification: "UNCLASSIFIED", Tags: []string{}}},
		{"rollback legacy", rollbackAlert, mappingAlertSnapshot{Classification: "UNCLASSIFIED", Tags: []string{}}},
	} {
		got := readMappingAlert(t, database, unchanged.id)
		if got.Classification != unchanged.want.Classification ||
			!slices.Equal(got.Tags, unchanged.want.Tags) {
			t.Errorf("%s alert after apply = %+v, want %+v", unchanged.name, got, unchanged.want)
		}
	}
	if countTableRows(t, database, "access_historical_mapping_applications") != 1 ||
		countTableRows(t, database, "access_historical_mapping_targets") != 1 ||
		countHistoricalMappingAuditEvents(t, database) != 1 {
		t.Error("mapping apply did not write exactly one application, target and audit event")
	}

	replayResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, applyBody)
	if replayResponse.code != http.StatusOK {
		t.Fatalf("mapping replay = %d: %s", replayResponse.code, replayResponse.body)
	}
	var replayed historicalMappingApplyBody
	decodeJSONBytes(t, replayResponse.body, &replayed)
	if !replayed.Replayed || replayed.ClassifiedAlerts != 1 ||
		replayed.Snapshot.ActivationPreview.Fingerprint != applied.Snapshot.ActivationPreview.Fingerprint ||
		replayed.Snapshot.Revision != applied.Snapshot.Revision {
		t.Errorf("mapping replay = %+v, want idempotent replay with refreshed preview", replayed)
	}
	if countTableRows(t, database, "access_historical_mapping_applications") != 1 ||
		countTableRows(t, database, "access_historical_mapping_targets") != 1 ||
		countHistoricalMappingAuditEvents(t, database) != 1 {
		t.Error("mapping replay wrote extra records or audit events")
	}

	staleActivation := postJSON(t, router, "/api/v1/access-policy/activate", adminToken, fmt.Sprintf(
		`{"expectedRevision":3,"previewFingerprint":%q,"confirmAccessLoss":true,"confirmWritersUpgraded":true}`,
		beforeApply.ActivationPreview.Fingerprint))
	if staleActivation.code != http.StatusConflict ||
		!strings.Contains(string(staleActivation.body), "VERSION_CONFLICT") {
		t.Errorf("activation with pre-mapping preview = %d: %s", staleActivation.code, staleActivation.body)
	}

	rollbackFreshResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/preview", adminToken,
		`{"rules":`+rollbackRules+`}`)
	if rollbackFreshResponse.code != http.StatusOK {
		t.Fatalf("fresh rollback mapping preview = %d: %s", rollbackFreshResponse.code, rollbackFreshResponse.body)
	}
	decodeJSONBytes(t, rollbackFreshResponse.body, &rollbackPreview)
	rollbackApply := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":3,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			rollbackPreview.Fingerprint, rollbackRules))
	if rollbackApply.code != http.StatusOK {
		t.Fatalf("rollback mapping apply = %d: %s", rollbackApply.code, rollbackApply.body)
	}
	var rollbackApplied historicalMappingApplyBody
	decodeJSONBytes(t, rollbackApply.body, &rollbackApplied)
	if rollbackApplied.Replayed || rollbackApplied.ClassifiedAlerts != 1 ||
		rollbackApplied.Snapshot.ActivationPreview.UnresolvedAlerts != 4 ||
		rollbackApplied.Snapshot.ActivationPreview.UnresolvedCases != 0 {
		t.Errorf("rollback mapping apply = %+v, want one classified alert and four remaining unresolved alerts", rollbackApplied)
	}
	rollbackSnapshot := readMappingAlert(t, database, rollbackAlert)
	if rollbackSnapshot.Classification != "CLASSIFIED" ||
		!slices.Equal(rollbackSnapshot.Tags, []string{"identity"}) {
		t.Errorf("rollback alert after apply = %+v, want CLASSIFIED [identity]", rollbackSnapshot)
	}
	if countTableRows(t, database, "access_historical_mapping_applications") != 2 ||
		countTableRows(t, database, "access_historical_mapping_targets") != 2 ||
		countHistoricalMappingAuditEvents(t, database) != 2 {
		t.Error("second mapping apply did not write exactly one more application, target and audit event")
	}

	const missingRules = `[{"detectionId":"det-missing","detectionVersion":"9.9.9","accessTags":["identity"]}]`
	missingPreviewResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/preview", adminToken,
		`{"rules":`+missingRules+`}`)
	if missingPreviewResponse.code != http.StatusOK {
		t.Fatalf("missing-rule mapping preview = %d: %s", missingPreviewResponse.code, missingPreviewResponse.body)
	}
	var missingPreview historicalMappingPreviewBody
	decodeJSONBytes(t, missingPreviewResponse.body, &missingPreview)
	noEligible := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":3,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			missingPreview.Fingerprint, missingRules))
	if noEligible.code != http.StatusConflict ||
		!strings.Contains(string(noEligible.body), "STATE_CONFLICT") ||
		!strings.Contains(string(noEligible.body), "no eligible") {
		t.Errorf("mapping apply with no eligible alerts = %d: %s", noEligible.code, noEligible.body)
	}

	activationResponse := postJSON(t, router, "/api/v1/access-policy/activate", adminToken, fmt.Sprintf(
		`{"expectedRevision":3,"previewFingerprint":%q,"confirmAccessLoss":true,"confirmWritersUpgraded":true}`,
		rollbackApplied.Snapshot.ActivationPreview.Fingerprint))
	if activationResponse.code != http.StatusOK {
		t.Fatalf("activate after mappings = %d: %s", activationResponse.code, activationResponse.body)
	}
	activated := decodePolicySnapshot(t, activationResponse.body)
	if activated.State != "ACTIVE" || activated.Revision != 4 {
		t.Errorf("activated after mappings = %+v, want ACTIVE revision 4", activated)
	}
	activePreviewResponse := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/preview", adminToken,
		`{"rules":`+detHistRules+`}`)
	if activePreviewResponse.code != http.StatusOK {
		t.Fatalf("active mapping preview = %d: %s", activePreviewResponse.code, activePreviewResponse.body)
	}
	var activePreview historicalMappingPreviewBody
	decodeJSONBytes(t, activePreviewResponse.body, &activePreview)
	if activePreview.State != "ACTIVE" || activePreview.Revision != 4 {
		t.Errorf("active mapping preview = %+v, want ACTIVE revision 4", activePreview)
	}
	activeApply := postJSON(t, router,
		"/api/v1/access-policy/historical-mappings/apply", adminToken, fmt.Sprintf(
			`{"expectedRevision":4,"previewFingerprint":%q,"rules":%s,"confirmClassification":true}`,
			activePreview.Fingerprint, detHistRules))
	if activeApply.code != http.StatusConflict ||
		!strings.Contains(string(activeApply.body), "STATE_CONFLICT") ||
		!strings.Contains(string(activeApply.body), "PREVIEW") {
		t.Errorf("mapping apply in ACTIVE = %d: %s", activeApply.code, activeApply.body)
	}
	if countHistoricalMappingAuditEvents(t, database) != 2 {
		t.Error("refused ACTIVE mapping apply wrote audit events")
	}
	if afterActive := readMappingAlert(t, database, histAlert); afterActive.Classification != "CLASSIFIED" {
		t.Errorf("ACTIVE refusal changed classified alert = %+v", afterActive)
	}
	finalState, _ := getPolicySnapshot(t, router, adminToken)
	if finalState.State != "ACTIVE" || finalState.Revision != 4 {
		t.Errorf("policy after ACTIVE mapping refusal = %+v, want ACTIVE revision 4", finalState)
	}

	var auditRows []struct {
		ActorID    string `gorm:"column:actor_id"`
		Action     string `gorm:"column:action"`
		TargetType string `gorm:"column:target_type"`
		TargetID   string `gorm:"column:target_id"`
		Changes    string `gorm:"column:changes"`
	}
	if err := database.Raw(`
		SELECT actor_id::text AS actor_id, action, target_type, target_id, changes::text AS changes
		FROM audit_events
		WHERE event_name = 'simple_siem.access.historical_mapping_classified'
		ORDER BY created_at, id`).Scan(&auditRows).Error; err != nil {
		t.Fatalf("read historical mapping audit: %v", err)
	}
	if len(auditRows) != 2 {
		t.Fatalf("historical mapping audit rows = %d, want 2", len(auditRows))
	}
	for _, row := range auditRows {
		var changes map[string]any
		if err := json.Unmarshal([]byte(row.Changes), &changes); err != nil {
			t.Fatalf("decode mapping audit changes %s: %v", row.Changes, err)
		}
		if row.ActorID != admin.UserID || row.Action != "classify_historical_alerts" ||
			row.TargetType != "ACCESS_POLICY" || row.TargetID != "access_policy" ||
			changes["classifiedAlerts"] != float64(1) ||
			changes["previewRevision"] != float64(3) {
			t.Errorf("historical mapping audit row = %+v changes %+v", row, changes)
		}
	}
}

package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/cases"
	"gorm.io/gorm"
)

func insertAuditRowForAccessTest(
	t *testing.T, database *gorm.DB, name, targetType, targetID string,
	changes map[string]any, at time.Time,
) string {
	t.Helper()
	encoded := []byte("null")
	if changes != nil {
		raw, err := json.Marshal(changes)
		if err != nil {
			t.Fatalf("encode audit changes: %v", err)
		}
		encoded = raw
	}
	var eventID string
	err := database.Raw(`
		INSERT INTO audit_events (event_name, event_category, event_outcome, actor_type,
		                          target_type, target_id, action, changes, created_at)
		VALUES (?, 'CASE', 'SUCCESS', 'SYSTEM', ?, ?, 'test', ?::jsonb, ?)
		RETURNING id::text AS id`,
		name, targetType, targetID, string(encoded), at,
	).Scan(&eventID).Error
	if err != nil {
		t.Fatalf("insert audit row %s: %v", name, err)
	}
	return eventID
}

func decodeAuditListForAccessTest(t *testing.T, body map[string]any) ([]string, int64) {
	t.Helper()
	items, ok := body["data"].([]any)
	if !ok {
		t.Fatalf("audit data = %T, want array", body["data"])
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("audit item = %T, want object", item)
		}
		id, _ := entry["id"].(string)
		ids = append(ids, id)
	}
	pagination, _ := body["pagination"].(map[string]any)
	total, _ := pagination["totalItems"].(float64)
	return ids, int64(total)
}

func TestActivePolicyScopesAuditListTotalsPaginationAndHiddenResources(t *testing.T) {
	fixture := newScopedFixture(t)
	router, database := fixture.router, fixture.database
	if err := database.Exec(`
		INSERT INTO role_permissions (role_name, permission)
		VALUES ('READ_ONLY', 'audit:read'), ('ANALYST', 'audit:read')
		ON CONFLICT DO NOTHING`).Error; err != nil {
		t.Fatalf("enable audit reads for scoped test roles: %v", err)
	}

	auditorEmail := "scope-auditor@example.com"
	auditorID, auditorToken := scopedUser(t, router, fixture.service, fixture.admin,
		auditorEmail, "Scope Auditor", "GLOBAL_AUDITOR")

	var baselineCount int64
	if err := database.Raw(`
		SELECT count(*) FROM audit_events
		WHERE target_type NOT IN ('CASE', 'ALERT')`).Scan(&baselineCount).Error; err != nil {
		t.Fatalf("read baseline audit count: %v", err)
	}

	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	unrelatedID := insertAuditRowForAccessTest(t, database, "simple_siem.user.updated",
		"USER", fixture.identityUserID, map[string]any{"note": "unrelated"}, base)
	identityCreated := insertAuditRowForAccessTest(t, database, "simple_siem.case.created",
		"CASE", fixture.identityCase.ID, nil, base.Add(1*time.Minute))
	identityAlertCreated := insertAuditRowForAccessTest(t, database, "simple_siem.alert.created",
		"ALERT", fixture.identityAlert, nil, base.Add(2*time.Minute))
	hiddenCaseCreated := insertAuditRowForAccessTest(t, database, "simple_siem.case.created",
		"CASE", fixture.hrCase.ID, nil, base.Add(3*time.Minute))
	hiddenAlertCreated := insertAuditRowForAccessTest(t, database, "simple_siem.alert.created",
		"ALERT", fixture.hrAlert, nil, base.Add(4*time.Minute))
	hiddenAlertLink := insertAuditRowForAccessTest(t, database, "simple_siem.case.alert_added",
		"CASE", fixture.identityCase.ID, map[string]any{"alertId": fixture.hrAlert}, base.Add(5*time.Minute))
	hiddenOverrideClose := insertAuditRowForAccessTest(t, database, "simple_siem.case.closed",
		"CASE", fixture.identityCase.ID, map[string]any{
			"alertCount": 1,
			"overrides":  []map[string]any{{"alertId": fixture.hrAlert, "outcome": "ACCEPTED"}},
		}, base.Add(6*time.Minute))
	hiddenRecurrence := insertAuditRowForAccessTest(t, database, "simple_siem.case.recurrence_linked",
		"CASE", fixture.identityCase.ID, map[string]any{"previousCaseId": fixture.hrCase.ID}, base.Add(7*time.Minute))
	visibleAlertLink := insertAuditRowForAccessTest(t, database, "simple_siem.case.alert_added",
		"CASE", fixture.identityCase.ID, map[string]any{"alertId": fixture.identityAlert}, base.Add(8*time.Minute))
	visibleClose := insertAuditRowForAccessTest(t, database, "simple_siem.case.closed",
		"CASE", fixture.identityCase.ID, map[string]any{
			"alertCount": 1,
			"overrides":  []map[string]any{{"alertId": fixture.identityAlert, "outcome": "ACCEPTED"}},
		}, base.Add(9*time.Minute))
	unclassifiedCreated := insertAuditRowForAccessTest(t, database, "simple_siem.case.created",
		"CASE", fixture.unclassifiedCase.ID, nil, base.Add(10*time.Minute))

	allEventIDs := []string{
		unrelatedID, identityCreated, identityAlertCreated, hiddenCaseCreated, hiddenAlertCreated,
		hiddenAlertLink, hiddenOverrideClose, hiddenRecurrence, visibleAlertLink, visibleClose,
		unclassifiedCreated,
	}

	t.Run("identity reader sees only its events and totals exclude hidden rows", func(t *testing.T) {
		body := scopedDecodeList(t, router, "/api/v1/audit-events?pageSize=100", fixture.identityToken)
		ids, total := decodeAuditListForAccessTest(t, body)
		wantVisible := []string{unrelatedID, identityCreated, identityAlertCreated,
			visibleAlertLink, visibleClose}
		for _, wantID := range wantVisible {
			if !slices.Contains(ids, wantID) {
				t.Errorf("identity audit lacks visible event %s", wantID)
			}
		}
		hiddenTestIDs := []string{hiddenCaseCreated, hiddenAlertCreated, hiddenAlertLink,
			hiddenOverrideClose, hiddenRecurrence, unclassifiedCreated}
		for _, hiddenID := range hiddenTestIDs {
			if slices.Contains(ids, hiddenID) {
				t.Errorf("identity audit returned hidden event %s", hiddenID)
			}
		}
		if total != baselineCount+int64(len(wantVisible)) {
			t.Errorf("identity audit total = %d, want %d", total,
				baselineCount+int64(len(wantVisible)))
		}
		if bodyText, _ := json.Marshal(body); containsAny(string(bodyText), fixture.hrAlert) {
			t.Errorf("identity audit leaked hidden alert id: %s", bodyText)
		}
		for _, hiddenID := range []string{hiddenCaseCreated, hiddenAlertCreated, hiddenAlertLink,
			hiddenOverrideClose, hiddenRecurrence, unclassifiedCreated} {
			response := get(router, "/api/v1/audit-events/"+hiddenID, "", bearer(fixture.identityToken))
			if response.Code != http.StatusNotFound {
				t.Errorf("identity GET hidden audit %s = %d, want 404: %s",
					hiddenID, response.Code, response.Body)
			}
		}
		filtered := scopedDecodeList(t, router,
			"/api/v1/audit-events?targetType=CASE&targetId="+fixture.hrCase.ID, fixture.identityToken)
		filteredIDs, filteredTotal := decodeAuditListForAccessTest(t, filtered)
		if len(filteredIDs) != 0 || filteredTotal != 0 {
			t.Errorf("identity filter on hidden target = %v total %d, want empty", filteredIDs, filteredTotal)
		}
	})

	t.Run("scope is applied before pagination", func(t *testing.T) {
		expectedTotal := baselineCount + 5
		seen := []string{}
		page := 1
		for {
			body := scopedDecodeList(t, router,
				fmt.Sprintf("/api/v1/audit-events?pageSize=2&page=%d", page), fixture.identityToken)
			ids, total := decodeAuditListForAccessTest(t, body)
			if total != expectedTotal {
				t.Fatalf("identity paged total = %d, want %d", total, expectedTotal)
			}
			if len(ids) == 0 {
				break
			}
			for _, id := range ids {
				if slices.Contains([]string{hiddenCaseCreated, hiddenAlertCreated, hiddenAlertLink,
					hiddenOverrideClose, hiddenRecurrence, unclassifiedCreated}, id) {
					t.Fatalf("identity page %d returned hidden audit %s", page, id)
				}
			}
			seen = append(seen, ids...)
			page++
			if page > 100 {
				t.Fatal("pagination did not finish")
			}
		}
		if int64(len(seen)) != expectedTotal {
			t.Errorf("paged identity audit count = %d, want %d", len(seen), expectedTotal)
		}
		for _, wantID := range []string{unrelatedID, identityCreated, identityAlertCreated,
			visibleAlertLink, visibleClose} {
			if !slices.Contains(seen, wantID) {
				t.Errorf("paged identity audit lacks visible event %s", wantID)
			}
		}
	})

	t.Run("case and alert read coverage both gate linked audit entries", func(t *testing.T) {
		body := scopedDecodeList(t, router, "/api/v1/audit-events?pageSize=100", fixture.noAlertToken)
		ids, total := decodeAuditListForAccessTest(t, body)
		for _, wantID := range []string{unrelatedID, identityCreated} {
			if !slices.Contains(ids, wantID) {
				t.Errorf("no-alert audit lacks visible event %s", wantID)
			}
		}
		for _, hiddenID := range []string{identityAlertCreated, visibleAlertLink, visibleClose,
			hiddenCaseCreated, hiddenAlertCreated, hiddenAlertLink, hiddenOverrideClose,
			hiddenRecurrence, unclassifiedCreated} {
			if slices.Contains(ids, hiddenID) {
				t.Errorf("no-alert audit returned hidden event %s", hiddenID)
			}
		}
		if total != baselineCount+2 {
			t.Errorf("no-alert audit total = %d, want %d", total, baselineCount+2)
		}
		for _, hiddenID := range []string{identityAlertCreated, visibleAlertLink, visibleClose} {
			response := get(router, "/api/v1/audit-events/"+hiddenID, "", bearer(fixture.noAlertToken))
			if response.Code != http.StatusNotFound {
				t.Errorf("no-alert GET audit %s = %d, want 404", hiddenID, response.Code)
			}
		}

		body = scopedDecodeList(t, router, "/api/v1/audit-events?pageSize=100", fixture.bothToken)
		ids, total = decodeAuditListForAccessTest(t, body)
		for _, wantID := range []string{unrelatedID, identityCreated, identityAlertCreated,
			hiddenCaseCreated, hiddenAlertCreated, hiddenAlertLink,
			hiddenOverrideClose, hiddenRecurrence, visibleAlertLink, visibleClose} {
			if !slices.Contains(ids, wantID) {
				t.Errorf("both audit lacks visible event %s", wantID)
			}
		}
		if slices.Contains(ids, unclassifiedCreated) {
			t.Errorf("both audit returned unclassified event %s", unclassifiedCreated)
		}
		if total != baselineCount+10 {
			t.Errorf("both audit total = %d, want %d", total, baselineCount+10)
		}
	})

	t.Run("admin without data grants sees only unrelated audit", func(t *testing.T) {
		body := scopedDecodeList(t, router, "/api/v1/audit-events?pageSize=100", fixture.adminToken)
		ids, total := decodeAuditListForAccessTest(t, body)
		if !slices.Contains(ids, unrelatedID) {
			t.Errorf("admin audit lacks unrelated event %s", unrelatedID)
		}
		for _, hiddenID := range []string{identityCreated, identityAlertCreated,
			hiddenCaseCreated, hiddenAlertCreated, hiddenAlertLink, hiddenOverrideClose,
			hiddenRecurrence, visibleAlertLink, visibleClose, unclassifiedCreated} {
			if slices.Contains(ids, hiddenID) {
				t.Errorf("admin audit returned hidden event %s", hiddenID)
			}
		}
		if total != baselineCount+1 {
			t.Errorf("admin audit total = %d, want %d", total, baselineCount+1)
		}
	})

	t.Run("global auditor reads every audit without gaining resource access", func(t *testing.T) {
		var expectedTotal int64
		if err := database.Raw("SELECT count(*) FROM audit_events").Scan(&expectedTotal).Error; err != nil {
			t.Fatalf("count all audit events: %v", err)
		}
		body := scopedDecodeList(t, router, "/api/v1/audit-events?pageSize=100", auditorToken)
		ids, total := decodeAuditListForAccessTest(t, body)
		for _, wantID := range allEventIDs {
			if !slices.Contains(ids, wantID) {
				t.Errorf("auditor audit ids lack %s", wantID)
			}
		}
		if total != expectedTotal {
			t.Errorf("auditor audit total = %d, want %d", total, expectedTotal)
		}
		for _, eventID := range []string{hiddenCaseCreated, unclassifiedCreated} {
			response := get(router, "/api/v1/audit-events/"+eventID, "", bearer(auditorToken))
			if response.Code != http.StatusOK {
				t.Errorf("auditor GET audit %s = %d, want 200: %s", eventID, response.Code, response.Body)
			}
		}
		for _, target := range []string{
			"/api/v1/cases/" + fixture.unclassifiedCase.ID,
			"/api/v1/alerts/" + fixture.unclassifiedAlert,
			"/api/v1/users/" + auditorID,
			"/api/v1/roles",
		} {
			response := get(router, target, "", bearer(auditorToken))
			if response.Code != http.StatusForbidden {
				t.Errorf("auditor GET %s = %d, want 403: %s", target, response.Code, response.Body)
			}
		}
		me := get(router, "/api/v1/me", "", bearer(auditorToken))
		if me.Code != http.StatusOK {
			t.Fatalf("auditor GET /me = %d: %s", me.Code, me.Body)
		}
		var profile struct {
			Roles       []string `json:"roles"`
			Permissions []string `json:"permissions"`
		}
		decodeJSON(t, me, &profile)
		if !slices.Equal(profile.Roles, []string{"GLOBAL_AUDITOR"}) ||
			!slices.Equal(profile.Permissions, []string{"audit:read"}) {
			t.Errorf("auditor roles/permissions = %v/%v, want [GLOBAL_AUDITOR]/[audit:read]",
				profile.Roles, profile.Permissions)
		}
	})

	t.Run("revocation hides scoped audit on the next request", func(t *testing.T) {
		removeScopedGrants(t, database, "READ_ONLY", "identity")
		var visibleUnrelated int64
		if err := database.Raw(`
			SELECT count(*) FROM audit_events
			WHERE target_type NOT IN ('CASE', 'ALERT')`).Scan(&visibleUnrelated).Error; err != nil {
			t.Fatalf("count unrelated audit events: %v", err)
		}
		body := scopedDecodeList(t, router, "/api/v1/audit-events?pageSize=100", fixture.identityToken)
		ids, total := decodeAuditListForAccessTest(t, body)
		if !slices.Contains(ids, unrelatedID) {
			t.Errorf("revoked identity audit lacks unrelated event %s", unrelatedID)
		}
		for _, hiddenID := range []string{identityCreated, identityAlertCreated,
			hiddenCaseCreated, hiddenAlertCreated, hiddenAlertLink, hiddenOverrideClose,
			hiddenRecurrence, visibleAlertLink, visibleClose, unclassifiedCreated} {
			if slices.Contains(ids, hiddenID) {
				t.Errorf("revoked identity audit returned hidden event %s", hiddenID)
			}
		}
		if total != visibleUnrelated {
			t.Errorf("revoked identity audit total = %d, want %d", total, visibleUnrelated)
		}
		response := get(router, "/api/v1/audit-events/"+identityCreated, "", bearer(fixture.identityToken))
		if response.Code != http.StatusNotFound {
			t.Errorf("revoked identity GET audit = %d, want 404", response.Code)
		}
		var expectedTotal int64
		if err := database.Raw("SELECT count(*) FROM audit_events").Scan(&expectedTotal).Error; err != nil {
			t.Fatalf("count audit events after revocation: %v", err)
		}
		auditorBody := scopedDecodeList(t, router, "/api/v1/audit-events?pageSize=100", auditorToken)
		_, auditorTotal := decodeAuditListForAccessTest(t, auditorBody)
		if auditorTotal != expectedTotal {
			t.Errorf("auditor total after revocation = %d, want %d", auditorTotal, expectedTotal)
		}
	})
}

func recoveryCaseKeys() []string {
	return []string{
		"accessClassification", "accessTags", "caseNumber", "closedAt", "closureReason",
		"createdAt", "firstEventAt", "id", "lastActivityAt", "lastEventAt", "outcome",
		"severity", "status", "title", "version",
	}
}

func recoveryAlertKeys() []string {
	return []string{
		"accessClassification", "accessTags", "createdAt", "detectionId", "detectionVersion",
		"evidenceCount", "firstEventAt", "id", "lastEventAt", "occurrenceCount", "severity",
		"status", "title",
	}
}

func assertExactKeys(t *testing.T, label string, object map[string]any, want []string) {
	t.Helper()
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	slices.Sort(got)
	sortedWant := slices.Clone(want)
	slices.Sort(sortedWant)
	if !slices.Equal(got, sortedWant) {
		t.Errorf("%s keys = %v, want %v", label, got, sortedWant)
	}
}

func TestAdministratorRecoveryReadIsBoundedAuditedAndNotPersistent(t *testing.T) {
	fixture := newScopedFixture(t)
	router, database := fixture.router, fixture.database

	var grantsBefore int64
	if err := database.Raw("SELECT count(*) FROM access_grants").Scan(&grantsBefore).Error; err != nil {
		t.Fatalf("count grants: %v", err)
	}
	ordinary := get(router, "/api/v1/cases/"+fixture.unclassifiedCase.ID, "", bearer(fixture.adminToken))
	if ordinary.Code != http.StatusNotFound {
		t.Fatalf("ordinary admin GET unclassified case = %d, want 404", ordinary.Code)
	}

	const reason = "Resolve legacy unclassified case for incident review."
	response := caseRequest(router, http.MethodPost,
		"/api/v1/recovery/cases/"+fixture.unclassifiedCase.ID,
		fmt.Sprintf(`{"reason":%q}`, reason), fixture.adminToken)
	if response.Code != http.StatusOK {
		t.Fatalf("POST recovery case = %d, want 200: %s", response.Code, response.Body)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("recovery Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	if containsAny(response.Body.String(), fixture.unclassifiedAlert) {
		t.Errorf("recovery response leaked alert id: %s", response.Body)
	}
	var body struct {
		ResourceType string         `json:"resourceType"`
		Case         map[string]any `json:"case"`
		Alert        map[string]any `json:"alert"`
	}
	decodeJSON(t, response, &body)
	if body.ResourceType != "CASE" || body.Case == nil || body.Alert != nil {
		t.Fatalf("recovery body = %+v, want one case resource", body)
	}
	assertExactKeys(t, "recovery case", body.Case, recoveryCaseKeys())
	if body.Case["id"] != fixture.unclassifiedCase.ID ||
		body.Case["title"] != fixture.unclassifiedCase.Title ||
		fmt.Sprint(body.Case["caseNumber"]) != fmt.Sprint(fixture.unclassifiedCase.Number) ||
		body.Case["accessClassification"] != "UNCLASSIFIED" {
		t.Errorf("recovered case = %v, want %s title %q UNCLASSIFIED",
			body.Case, fixture.unclassifiedCase.ID, fixture.unclassifiedCase.Title)
	}
	if tags, ok := body.Case["accessTags"].([]any); !ok || len(tags) != 0 {
		t.Errorf("recovered case accessTags = %v, want empty array", body.Case["accessTags"])
	}

	var auditRow struct {
		EventCategory  string `gorm:"column:event_category"`
		EventOutcome   string `gorm:"column:event_outcome"`
		ActorType      string `gorm:"column:actor_type"`
		ActorID        string `gorm:"column:actor_id"`
		ActorSessionID string `gorm:"column:actor_session_id"`
		TargetType     string `gorm:"column:target_type"`
		TargetID       string `gorm:"column:target_id"`
		Action         string `gorm:"column:action"`
		Reason         string `gorm:"column:reason"`
	}
	err := database.Raw(`
		SELECT event_category, event_outcome, actor_type, actor_id::text AS actor_id,
		       actor_session_id::text AS actor_session_id, target_type, target_id,
		       action, changes->>'reason' AS reason
		FROM audit_events
		WHERE event_name = 'simple_siem.access.recovery_read'`).Scan(&auditRow).Error
	if err != nil {
		t.Fatalf("read recovery audit row: %v", err)
	}
	if auditRow.EventCategory != "AUTHORIZATION" || auditRow.EventOutcome != "SUCCESS" ||
		auditRow.ActorType != "USER" || auditRow.ActorID != fixture.admin.UserID ||
		auditRow.ActorSessionID == "" || auditRow.TargetType != "CASE" ||
		auditRow.TargetID != fixture.unclassifiedCase.ID || auditRow.Action != "recover_read" ||
		auditRow.Reason != reason {
		t.Errorf("recovery audit row = %+v, want actor/session/case/action/reason", auditRow)
	}

	var grantsAfter int64
	if err := database.Raw("SELECT count(*) FROM access_grants").Scan(&grantsAfter).Error; err != nil {
		t.Fatalf("count grants after recovery: %v", err)
	}
	if grantsAfter != grantsBefore {
		t.Errorf("grants after recovery = %d, want %d (no persistent entitlement)", grantsAfter, grantsBefore)
	}
	ordinary = get(router, "/api/v1/cases/"+fixture.unclassifiedCase.ID, "", bearer(fixture.adminToken))
	if ordinary.Code != http.StatusNotFound {
		t.Errorf("ordinary admin GET after recovery = %d, want 404", ordinary.Code)
	}

	// Recovery by case number and for an alert are bounded to that resource.
	byNumber := caseRequest(router, http.MethodPost,
		fmt.Sprintf("/api/v1/recovery/cases/%d", fixture.unclassifiedCase.Number),
		fmt.Sprintf(`{"reason":%q}`, reason), fixture.adminToken)
	if byNumber.Code != http.StatusOK {
		t.Fatalf("POST recovery by number = %d, want 200: %s", byNumber.Code, byNumber.Body)
	}
	decodeJSON(t, byNumber, &body)
	if body.Case == nil || body.Case["id"] != fixture.unclassifiedCase.ID {
		t.Errorf("recovery by number = %+v, want case %s", body.Case, fixture.unclassifiedCase.ID)
	}

	alertResponse := caseRequest(router, http.MethodPost,
		"/api/v1/recovery/alerts/"+fixture.unclassifiedAlert,
		fmt.Sprintf(`{"reason":%q}`, reason), fixture.adminToken)
	if alertResponse.Code != http.StatusOK {
		t.Fatalf("POST recovery alert = %d, want 200: %s", alertResponse.Code, alertResponse.Body)
	}
	var alertBody struct {
		ResourceType string         `json:"resourceType"`
		Case         map[string]any `json:"case"`
		Alert        map[string]any `json:"alert"`
	}
	decodeJSON(t, alertResponse, &alertBody)
	if alertBody.ResourceType != "ALERT" || alertBody.Case != nil || alertBody.Alert == nil {
		t.Fatalf("alert recovery body = %+v, want one alert resource", alertBody)
	}
	assertExactKeys(t, "recovery alert", alertBody.Alert, recoveryAlertKeys())
	if alertBody.Alert["id"] != fixture.unclassifiedAlert ||
		alertBody.Alert["accessClassification"] != "UNCLASSIFIED" {
		t.Errorf("recovered alert = %v, want %s UNCLASSIFIED", alertBody.Alert, fixture.unclassifiedAlert)
	}
	if containsAny(alertResponse.Body.String(), fixture.unclassifiedCase.ID) {
		t.Errorf("alert recovery response leaked linked case id: %s", alertResponse.Body)
	}
}

func TestRecoveryRejectsDeniedRequestsAndFailsClosedWhenAuditFails(t *testing.T) {
	fixture := newScopedFixture(t)
	router, database := fixture.router, fixture.database
	const body = `{"reason":"Need to inspect the restricted case."}`

	for _, test := range []struct {
		name   string
		token  string
		target string
	}{
		{"identity reader", fixture.identityToken, "/api/v1/recovery/cases/" + fixture.identityCase.ID},
		{"hr writer", fixture.hrToken, "/api/v1/recovery/alerts/" + fixture.hrAlert},
		{"no alert reader", fixture.noAlertToken, "/api/v1/recovery/cases/" + fixture.identityCase.ID},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := caseRequest(router, http.MethodPost, test.target, body, test.token)
			if response.Code != http.StatusForbidden {
				t.Fatalf("non-admin recovery = %d, want 403: %s", response.Code, response.Body)
			}
		})
	}

	_, auditorToken := scopedUser(t, router, fixture.service, fixture.admin,
		"scope-auditor-denied@example.com", "Denied Auditor", "GLOBAL_AUDITOR")
	response := caseRequest(router, http.MethodPost,
		"/api/v1/recovery/cases/"+fixture.identityCase.ID, body, auditorToken)
	if response.Code != http.StatusForbidden {
		t.Fatalf("global auditor recovery = %d, want 403: %s", response.Code, response.Body)
	}

	// Validation and hidden/malformed targets never disclose data.
	invalidBodies := []string{
		`{}`,
		`{"reason":"   "}`,
		fmt.Sprintf(`{"reason":%q}`, string(make([]rune, 501))),
		`{"reason":"x","unexpected":true}`,
	}
	for _, invalid := range invalidBodies {
		response := caseRequest(router, http.MethodPost,
			"/api/v1/recovery/cases/"+fixture.identityCase.ID, invalid, fixture.adminToken)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid recovery body %q = %d, want 400: %s", invalid, response.Code, response.Body)
		}
	}
	for _, target := range []string{
		"/api/v1/recovery/cases/not-a-uuid",
		"/api/v1/recovery/cases/999999999",
		"/api/v1/recovery/alerts/not-a-uuid",
		"/api/v1/recovery/alerts/" + newTestUUID(),
	} {
		response := caseRequest(router, http.MethodPost, target, body, fixture.adminToken)
		if response.Code != http.StatusNotFound {
			t.Errorf("missing recovery target %s = %d, want 404: %s", target, response.Code, response.Body)
		}
	}

	var successes int64
	if err := database.Raw(
		"SELECT count(*) FROM audit_events WHERE event_name = 'simple_siem.access.recovery_read'",
	).Scan(&successes).Error; err != nil {
		t.Fatalf("count recovery audits: %v", err)
	}
	if successes != 0 {
		t.Fatalf("recovery audit rows after denied requests = %d, want 0", successes)
	}

	if err := database.Exec(`
		CREATE FUNCTION fail_recovery_audit() RETURNS trigger AS $$
		BEGIN
			IF NEW.event_name = 'simple_siem.access.recovery_read' THEN
				RAISE EXCEPTION 'recovery audit storage unavailable';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`).Error; err != nil {
		t.Fatalf("create audit failure function: %v", err)
	}
	if err := database.Exec(`
		CREATE TRIGGER fail_recovery_audit_trigger BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_recovery_audit()`).Error; err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}

	const title = "Restricted recovery case must not leak"
	hiddenCase := insertScopedCase(t, database, title)
	hiddenAlert := insertScopedAlert(t, database, "Hidden recovery alert", []string{"identity"}, false, nil)
	if err := database.Exec("INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)",
		hiddenCase.ID, hiddenAlert).Error; err != nil {
		t.Fatalf("link hidden recovery alert: %v", err)
	}

	failed := caseRequest(router, http.MethodPost,
		"/api/v1/recovery/cases/"+hiddenCase.ID, body, fixture.adminToken)
	if failed.Code == http.StatusOK {
		t.Fatalf("recovery succeeded while audit failed: %s", failed.Body)
	}
	if failed.Code != http.StatusServiceUnavailable {
		t.Errorf("recovery with audit failure = %d, want 503: %s", failed.Code, failed.Body)
	}
	if containsAny(failed.Body.String(), title, hiddenCase.ID, hiddenAlert) {
		t.Errorf("failed recovery leaked resource data: %s", failed.Body)
	}
	assertErrorCode(t, failed, "AUDIT_UNAVAILABLE", "recovery audit")

	alertFailed := caseRequest(router, http.MethodPost,
		"/api/v1/recovery/alerts/"+hiddenAlert, body, fixture.adminToken)
	if alertFailed.Code != http.StatusServiceUnavailable || containsAny(alertFailed.Body.String(), hiddenAlert) {
		t.Errorf("alert recovery with audit failure = %d: %s", alertFailed.Code, alertFailed.Body)
	}
}

func TestRecoveryDeniesAfterAdministratorRoleRevocation(t *testing.T) {
	fixture := newScopedFixture(t)
	router, database := fixture.router, fixture.database

	// A second admin is created through the service, then stripped of ADMIN
	// after the session exists; recovery must re-check the role on each request.
	second := apiCreateUser(t, fixture.service, fixture.admin,
		"recovery-admin@example.com", "Recovery Admin", "ADMIN")
	apiActivateUser(t, fixture.service, fixture.admin, second.User.ID, scopedPassword)
	token := loginTokenFor(t, router, "recovery-admin@example.com", scopedPassword)
	const body = `{"reason":"Verify recovery after revocation."}`

	before := caseRequest(router, http.MethodPost,
		"/api/v1/recovery/cases/"+fixture.unclassifiedCase.ID, body, token)
	if before.Code != http.StatusOK {
		t.Fatalf("recovery before revocation = %d, want 200: %s", before.Code, before.Body)
	}

	if err := database.Exec(
		"DELETE FROM user_roles WHERE user_id = ? AND role_name = 'ADMIN'", second.User.ID,
	).Error; err != nil {
		t.Fatalf("remove admin role: %v", err)
	}

	after := caseRequest(router, http.MethodPost,
		"/api/v1/recovery/cases/"+fixture.unclassifiedCase.ID, body, token)
	if after.Code != http.StatusForbidden {
		t.Fatalf("recovery after ADMIN revocation = %d, want 403: %s", after.Code, after.Body)
	}
	if containsAny(after.Body.String(), fixture.unclassifiedCase.Title) {
		t.Errorf("denied recovery leaked case data: %s", after.Body)
	}
}

func TestRoleAssignmentEscalationDeniedOverHTTP(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, _ := apiAdmin(t, router, service)
	apiInsertPermissionRole(t, database, "HELPDESK_ESCALATION", "user:write", "role:assign")
	helpdesk := apiCreateUser(t, service, admin, "helpscalation@example.com", "Help Desk", "HELPDESK_ESCALATION")
	apiActivateUser(t, service, admin, helpdesk.User.ID, scopedPassword)
	token := loginTokenFor(t, router, "helpscalation@example.com", scopedPassword)
	target := apiCreateUser(t, service, admin, "escalation-target@example.com", "Target")

	for _, test := range []struct {
		name   string
		path   string
		body   string
		status int
	}{
		{"other user exceeds permissions", "/api/v1/users/" + target.User.ID + "/roles",
			`{"role":"ANALYST"}`, http.StatusForbidden},
		{"self assignment exceeds permissions", "/api/v1/users/" + helpdesk.User.ID + "/roles",
			`{"role":"READ_ONLY"}`, http.StatusForbidden},
		{"global auditor is admin only", "/api/v1/users/" + helpdesk.User.ID + "/roles",
			`{"role":"GLOBAL_AUDITOR"}`, http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := caseRequest(router, http.MethodPost, test.path, test.body, token)
			if response.Code != test.status {
				t.Fatalf("POST %s = %d, want %d: %s", test.path, response.Code, test.status, response.Body)
			}
			assertNoStore(t, response)
			assertErrorCode(t, response, "FORBIDDEN", "")
		})
	}
	stored, err := service.GetUser(t.Context(), helpdesk.User.ID)
	if err != nil {
		t.Fatalf("GetUser helpdesk: %v", err)
	}
	if !slices.Equal(stored.Roles, []string{"HELPDESK_ESCALATION"}) {
		t.Errorf("helpdesk roles after refusals = %v, want unchanged", stored.Roles)
	}
}

func TestActivePolicyAssignmentsAndLinkedEvidenceAreScopedEndToEnd(t *testing.T) {
	fixture := newScopedFixture(t)
	router, database := fixture.router, fixture.database

	insertCaseEvidence(t, database, fixture.mixedIDAlert)
	insertCaseEvidence(t, database, fixture.mixedHRAlert)
	insertCaseEvidence(t, database, fixture.identityAlert)

	mixedBefore := caseState{}
	if err := database.Raw(`
		SELECT status, assignee_user_id::text AS assignee_user_id, version
		FROM cases WHERE id = ?`, fixture.mixedCase.ID).Scan(&mixedBefore).Error; err != nil {
		t.Fatalf("read mixed case: %v", err)
	}

	// HR alone cannot see, assign or mutate the mixed case or its evidence.
	hiddenAssign := caseRequest(router, http.MethodPatch,
		"/api/v1/cases/"+fixture.mixedCase.ID,
		fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, fixture.hrUserID, mixedBefore.Version),
		fixture.hrToken)
	if hiddenAssign.Code != http.StatusNotFound {
		t.Errorf("hr assign hidden mixed case = %d, want 404: %s", hiddenAssign.Code, hiddenAssign.Body)
	}
	hiddenEvidence := get(router,
		"/api/v1/alerts/"+fixture.mixedHRAlert+"/evidence", "", bearer(fixture.hrToken))
	if hiddenEvidence.Code != http.StatusNotFound {
		t.Errorf("hr linked evidence on mixed case = %d, want 404: %s", hiddenEvidence.Code, hiddenEvidence.Body)
	}
	hiddenTimeline := get(router,
		"/api/v1/cases/"+fixture.mixedCase.ID+"/timeline?kind=EVIDENCE", "", bearer(fixture.hrToken))
	if hiddenTimeline.Code != http.StatusNotFound {
		t.Errorf("hr mixed timeline = %d, want 404: %s", hiddenTimeline.Code, hiddenTimeline.Body)
	}

	// Visible HR case: an invisible assignee is rejected, a visible target works.
	hrBefore := caseState{}
	if err := database.Raw(`
		SELECT status, assignee_user_id::text AS assignee_user_id, version
		FROM cases WHERE id = ?`, fixture.hrCase.ID).Scan(&hrBefore).Error; err != nil {
		t.Fatalf("read hr case: %v", err)
	}
	invalidAssignee := caseRequest(router, http.MethodPatch,
		"/api/v1/cases/"+fixture.hrCase.ID,
		fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, fixture.identityUserID, hrBefore.Version),
		fixture.hrToken)
	if invalidAssignee.Code != http.StatusBadRequest {
		t.Errorf("hr assign invisible target = %d, want 400: %s",
			invalidAssignee.Code, invalidAssignee.Body)
	}
	visibleAssign := caseRequest(router, http.MethodPatch,
		"/api/v1/cases/"+fixture.hrCase.ID,
		fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, fixture.bothUserID, hrBefore.Version),
		fixture.hrToken)
	if visibleAssign.Code != http.StatusOK {
		t.Fatalf("hr assign visible case to visible target = %d, want 200: %s",
			visibleAssign.Code, visibleAssign.Body)
	}
	var assigned cases.CaseDetail
	decodeJSON(t, visibleAssign, &assigned)
	if assigned.Assignee == nil || assigned.Assignee.ID != fixture.bothUserID {
		t.Errorf("assigned case assignee = %+v, want %s", assigned.Assignee, fixture.bothUserID)
	}

	// Full coverage reads linked evidence and the mixed queue; partial reads do not.
	bothList := get(router, "/api/v1/alerts?limit=50", "", bearer(fixture.bothToken))
	if bothList.Code != http.StatusOK {
		t.Fatalf("both alert list = %d: %s", bothList.Code, bothList.Body)
	}
	if !containsAny(bothList.Body.String(), fixture.mixedIDAlert) {
		t.Errorf("both alert list lacks the mixed alert: %s", bothList.Body)
	}
	hrList := get(router, "/api/v1/alerts?limit=50", "", bearer(fixture.hrToken))
	if hrList.Code != http.StatusOK {
		t.Fatalf("hr alert list = %d: %s", hrList.Code, hrList.Body)
	}
	if containsAny(hrList.Body.String(), fixture.mixedIDAlert, fixture.mixedHRAlert) {
		t.Errorf("hr alert list leaked mixed alerts: %s", hrList.Body)
	}
	bothEvidence := get(router, "/api/v1/alerts/"+fixture.mixedHRAlert+"/evidence",
		"", bearer(fixture.bothToken))
	if bothEvidence.Code != http.StatusOK {
		t.Fatalf("both mixed evidence = %d: %s", bothEvidence.Code, bothEvidence.Body)
	}
	bothTimeline := get(router, "/api/v1/cases/"+fixture.mixedCase.ID+"/timeline?kind=EVIDENCE",
		"", bearer(fixture.bothToken))
	if bothTimeline.Code != http.StatusOK {
		t.Fatalf("both mixed timeline = %d: %s", bothTimeline.Code, bothTimeline.Body)
	}

	// The mixed case still cannot be closed by a partial set of write grants.
	mixedClose := caseRequest(router, http.MethodPost,
		"/api/v1/cases/"+fixture.mixedCase.ID+"/close",
		fmt.Sprintf(`{"outcome":"ACCEPTED","closureReason":"OTHER","conclusion":"Denied.","version":%d}`,
			mixedBefore.Version), fixture.bothToken)
	if mixedClose.Code != http.StatusForbidden {
		t.Errorf("both close mixed case = %d, want 403: %s", mixedClose.Code, mixedClose.Body)
	}
}

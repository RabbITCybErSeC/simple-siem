package api_test

import (
	"net/http"
	"slices"
	"testing"
)

func TestPreviewKeepsExistingCaseAuthorization(t *testing.T) {
	router, service, database, _ := newAPIRouter(t)
	admin, _ := apiAdmin(t, router, service)
	_, analystToken := caseAnalystLogin(t, router, service, admin)

	var policyState string
	var revision int64
	if err := database.Raw("SELECT state, revision FROM access_policy WHERE id").Row().Scan(&policyState, &revision); err != nil {
		t.Fatalf("read access policy: %v", err)
	}
	if policyState != "PREVIEW" || revision != 1 {
		t.Fatalf("access policy = %s revision %d, want PREVIEW revision 1", policyState, revision)
	}

	caseID, _ := insertCaseRow(t, database, caseSeed{Title: "Legacy preview case"})
	insertCaseAlert(t, database, caseID)

	response := get(router, "/api/v1/cases", "", bearer(analystToken))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cases = %d, want 200: %s", response.Code, response.Body)
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	decodeJSON(t, response, &list)
	found := slices.ContainsFunc(list.Data, func(item struct {
		ID string `json:"id"`
	}) bool {
		return item.ID == caseID
	})
	if !found {
		t.Errorf("PREVIEW hid unclassified case %s from the analyst queue", caseID)
	}

	response = get(router, "/api/v1/cases/"+caseID, "", bearer(analystToken))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/cases/%s = %d, want 200: %s", caseID, response.Code, response.Body)
	}
	response = get(router, "/api/v1/cases/"+caseID+"/alerts", "", bearer(analystToken))
	if response.Code != http.StatusOK {
		t.Fatalf("GET case alerts = %d, want 200: %s", response.Code, response.Body)
	}

	var grants int64
	if err := database.Raw("SELECT count(*) FROM access_grants").Scan(&grants).Error; err != nil {
		t.Fatalf("count access grants: %v", err)
	}
	if grants != 0 {
		t.Errorf("PREVIEW seeded %d grants, want none", grants)
	}
}

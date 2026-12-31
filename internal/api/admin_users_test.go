package api_test

import (
	"net/http"
	"slices"
	"strconv"
	"testing"
)

func TestMeExposesCurrentPermissions(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	_, token := apiAdmin(t, router, service)

	response := get(router, "/api/v1/me", "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me = %d, want 200: %s", response.Code, response.Body)
	}
	var body struct {
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	decodeJSON(t, response, &body)
	if !slices.Equal(body.Roles, []string{"ADMIN"}) {
		t.Errorf("roles = %v, want [ADMIN]", body.Roles)
	}
	if len(body.Permissions) == 0 || !slices.Contains(body.Permissions, "user:read") ||
		!slices.Contains(body.Permissions, "user:write") || !slices.Contains(body.Permissions, "role:assign") {
		t.Errorf("permissions = %v, want the ADMIN permissions including user:read, user:write, role:assign", body.Permissions)
	}
	if !slices.IsSorted(body.Permissions) {
		t.Errorf("permissions = %v, want them sorted", body.Permissions)
	}
}

func TestRemovedRoleChangesExistingSessionPermissions(t *testing.T) {
	router, service, _, _ := newAPIRouter(t)
	admin, adminToken := apiAdmin(t, router, service)
	const email = "permission-target@example.com"
	analyst := apiCreateUser(t, service, admin, email, "Permission Target", "ANALYST")
	apiActivateUser(t, service, admin, analyst.User.ID, analystPassword)
	targetToken := loginTokenFor(t, router, email, analystPassword)

	response := get(router, "/api/v1/me", "", bearer(targetToken))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me before removal = %d, want 200: %s", response.Code, response.Body)
	}
	var before struct {
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	decodeJSON(t, response, &before)
	if !slices.Equal(before.Roles, []string{"ANALYST"}) ||
		!slices.Contains(before.Permissions, "case:read") ||
		slices.Contains(before.Permissions, "user:read") {
		t.Errorf("before removal roles = %v permissions = %v, want ANALYST with case:read and no user:read", before.Roles, before.Permissions)
	}

	response = send(router, http.MethodDelete, "/api/v1/users/"+analyst.User.ID+"/roles/ANALYST", "", bearer(adminToken))
	if response.Code != http.StatusOK {
		t.Fatalf("DELETE role = %d, want 200: %s", response.Code, response.Body)
	}

	response = get(router, "/api/v1/me", "", bearer(targetToken))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/me after removal = %d, want 200: %s", response.Code, response.Body)
	}
	var after struct {
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	decodeJSON(t, response, &after)
	if len(after.Roles) != 0 || after.Permissions == nil || len(after.Permissions) != 0 {
		t.Errorf("after removal roles = %v permissions = %v, want empty arrays", after.Roles, after.Permissions)
	}

	response = get(router, "/api/v1/cases", "", bearer(targetToken))
	if response.Code != http.StatusForbidden {
		t.Fatalf("GET cases after role removal = %d, want 403: %s", response.Code, response.Body)
	}
	assertErrorCode(t, response, "FORBIDDEN", "permission denied")

	current := get(router, "/api/v1/users/"+analyst.User.ID, "", bearer(adminToken))
	if current.Code != http.StatusOK {
		t.Fatalf("GET user before disable = %d, want 200: %s", current.Code, current.Body)
	}
	var target userBody
	decodeJSON(t, current, &target)

	response = sendJSONWithHeaders(
		router, http.MethodPost, "/api/v1/users/"+analyst.User.ID+"/disable", bearer(adminToken),
		`{"version":`+strconv.Itoa(target.Version)+`}`,
	)
	if response.Code != http.StatusOK {
		t.Fatalf("disable user = %d, want 200: %s", response.Code, response.Body)
	}

	response = get(router, "/api/v1/me", "", bearer(targetToken))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/me for a disabled user = %d, want 401: %s", response.Code, response.Body)
	}
	assertErrorCode(t, response, "AUTHENTICATION_REQUIRED", "authentication required")
}

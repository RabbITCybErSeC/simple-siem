package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/api"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/RabbITCybErSeC/simple-siem/internal/cases"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	scopedPassword = "scope analyst horse battery"

	scopedIdentityEmail = "scope-identity@example.com"
	scopedHREmail       = "scope-hr@example.com"
	scopedBothEmail     = "scope-both@example.com"
	scopedNoAlertEmail  = "scope-no-alert@example.com"
)

type scopedCaseRef struct {
	ID       string
	Number   int64
	Title    string
	AlertIDs []string
}

type scopedFixture struct {
	router   *gin.Engine
	service  *auth.Service
	database *gorm.DB
	admin    auth.Actor

	adminToken     string
	identityToken  string
	hrToken        string
	bothToken      string
	noAlertToken   string
	identityUserID string
	hrUserID       string
	bothUserID     string
	noAlertUserID  string

	identityCase      scopedCaseRef
	hrCase            scopedCaseRef
	mixedCase         scopedCaseRef
	unclassifiedCase  scopedCaseRef
	identityAlert     string
	hrAlert           string
	mixedIDAlert      string
	mixedHRAlert      string
	unclassifiedAlert string
	unlinkedIdentity  string
	unlinkedHR        string
}

func newScopedRouter(t *testing.T) (*gin.Engine, *auth.Service, *gorm.DB) {
	t.Helper()
	database := databasetest.New(t)
	logger := slog.New(slog.DiscardHandler)
	service, err := auth.NewService(
		context.Background(),
		database,
		auth.Settings{IdleTimeout: 30 * time.Minute, AbsoluteLifetime: 12 * time.Hour},
		logger,
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	router := api.NewRouter(api.Dependencies{
		Logger:        logger,
		Auth:          service,
		AuditDatabase: database,
		Cases:         cases.NewService(database, authTestPublicURL, 50),
		Alerts:        &alerts.Reader{Database: database},
		PublicURL:     authTestPublicURL,
	})
	return router, service, database
}

func activateScopedPolicy(t *testing.T, database *gorm.DB) {
	t.Helper()
	if err := database.Exec(
		"UPDATE access_policy SET state = 'ACTIVE', revision = revision + 1, updated_at = now() WHERE id",
	).Error; err != nil {
		t.Fatalf("activate test policy: %v", err)
	}
}

func insertScopedGrant(t *testing.T, database *gorm.DB, role, tag string, actions ...string) {
	t.Helper()
	for _, action := range actions {
		if err := database.Exec(
			"INSERT INTO access_grants (role_name, access_tag, permission) VALUES (?, ?, ?)",
			role, tag, action,
		).Error; err != nil {
			t.Fatalf("grant %s %s to %s: %v", action, tag, role, err)
		}
	}
}

func removeScopedGrants(t *testing.T, database *gorm.DB, role, tag string) {
	t.Helper()
	if err := database.Exec(
		"DELETE FROM access_grants WHERE role_name = ? AND access_tag = ?", role, tag,
	).Error; err != nil {
		t.Fatalf("remove grants for %s/%s: %v", role, tag, err)
	}
}

func scopedUser(
	t *testing.T, router http.Handler, service *auth.Service, admin auth.Actor,
	email, displayName string, roles ...string,
) (string, string) {
	t.Helper()
	user := apiCreateUser(t, service, admin, email, displayName, roles...)
	apiActivateUser(t, service, admin, user.User.ID, scopedPassword)
	token := loginTokenFor(t, router, email, scopedPassword)
	return user.User.ID, token
}

func insertScopedAlert(
	t *testing.T, database *gorm.DB, title string, tags []string, unclassified bool, previousAlertID *string,
) string {
	t.Helper()
	classification := "CLASSIFIED"
	encodedTags := "[]"
	if unclassified {
		classification = "UNCLASSIFIED"
	} else {
		normalized, err := access.NormalizeTags(tags)
		if err != nil {
			t.Fatalf("normalize tags %v: %v", tags, err)
		}
		raw, err := json.Marshal(normalized)
		if err != nil {
			t.Fatalf("encode tags: %v", err)
		}
		encodedTags = string(raw)
	}
	const subject = `{"time":1778493660000,"class_uid":3002,"category_uid":3,"activity_id":1,"type_uid":300201,"severity_id":1,"metadata":{"version":"1.9.0","product":{"vendor_name":"test","name":"test"}},"user":{"name":"alice"},"dst_endpoint":{"hostname":"web01"}}`
	var alertID string
	err := database.Raw(`
		INSERT INTO alerts (detection_id, detection_version, identity_hash, identity_schema_version,
		                    identity, subject, summary, severity, status, first_event_at,
		                    last_event_at, evidence_count, occurrence_count, previous_alert_id,
		                    access_classification, access_tags)
		VALUES ('brute-force', '1.0.0', gen_random_uuid()::text, 1, '{}'::jsonb, ?::jsonb,
		        ?, 'HIGH', 'OPEN', now() - interval '20 minutes', now() - interval '10 minutes',
		        1, 1, ?, ?, ?::jsonb)
		RETURNING id::text AS id`,
		subject, title, previousAlertID, classification, encodedTags,
	).Scan(&alertID).Error
	if err != nil {
		t.Fatalf("insert scoped alert %q: %v", title, err)
	}
	return alertID
}

func insertScopedCase(t *testing.T, database *gorm.DB, title string, alertIDs ...string) scopedCaseRef {
	t.Helper()
	var inserted struct {
		ID     string `gorm:"column:id"`
		Number int64  `gorm:"column:case_number"`
	}
	err := database.Raw(`
		INSERT INTO cases (title, status, severity, detection_id,
		                   first_event_at, last_event_at)
		VALUES (?, 'OPEN', 'HIGH', 'brute-force',
		        now() - interval '20 minutes', now() - interval '10 minutes')
		RETURNING id::text AS id, case_number`,
		title,
	).Scan(&inserted).Error
	if err != nil {
		t.Fatalf("insert scoped case %q: %v", title, err)
	}
	for _, alertID := range alertIDs {
		if err := database.Exec(
			"INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)", inserted.ID, alertID,
		).Error; err != nil {
			t.Fatalf("link alert %s to case %s: %v", alertID, inserted.ID, err)
		}
	}
	return scopedCaseRef{ID: inserted.ID, Number: inserted.Number, Title: title, AlertIDs: alertIDs}
}

func newScopedFixture(t *testing.T) *scopedFixture {
	t.Helper()
	router, service, database := newScopedRouter(t)
	admin, adminToken := apiAdmin(t, router, service)
	activateScopedPolicy(t, database)
	insertScopedGrant(t, database, "READ_ONLY", "identity", "case:read", "alert:read")
	insertScopedGrant(t, database, "ANALYST", "hr",
		"alert:read", "case:read", "case:write", "case:close", "case:merge")
	// The security engineer can read case metadata but has no alert grant.
	insertScopedGrant(t, database, "SECURITY_ENGINEER", "identity", "case:read")

	identityID, identityToken := scopedUser(t, router, service, admin, scopedIdentityEmail, "Identity Reader", "READ_ONLY")
	hrID, hrToken := scopedUser(t, router, service, admin, scopedHREmail, "HR Writer", "ANALYST")
	bothID, bothToken := scopedUser(t, router, service, admin, scopedBothEmail, "Mixed Reader", "ANALYST", "READ_ONLY")
	noAlertID, noAlertToken := scopedUser(t, router, service, admin, scopedNoAlertEmail, "No Alert Reader", "SECURITY_ENGINEER")

	identityAlert := insertScopedAlert(t, database, "Identity alert", []string{"identity"}, false, nil)
	hrAlert := insertScopedAlert(t, database, "HR alert", []string{"hr"}, false, nil)
	mixedIDAlert := insertScopedAlert(t, database, "Mixed identity alert", []string{"identity"}, false, nil)
	mixedHRAlert := insertScopedAlert(t, database, "Mixed HR alert", []string{"hr"}, false, nil)
	unclassifiedAlert := insertScopedAlert(t, database, "Legacy unclassified alert", nil, true, nil)
	unlinkedIdentity := insertScopedAlert(t, database, "Unlinked identity alert", []string{"identity"}, false, nil)
	unlinkedHR := insertScopedAlert(t, database, "Unlinked HR alert", []string{"hr"}, false, nil)

	fixture := &scopedFixture{
		router:            router,
		service:           service,
		database:          database,
		admin:             admin,
		adminToken:        adminToken,
		identityToken:     identityToken,
		hrToken:           hrToken,
		bothToken:         bothToken,
		noAlertToken:      noAlertToken,
		identityUserID:    identityID,
		hrUserID:          hrID,
		bothUserID:        bothID,
		noAlertUserID:     noAlertID,
		identityAlert:     identityAlert,
		hrAlert:           hrAlert,
		mixedIDAlert:      mixedIDAlert,
		mixedHRAlert:      mixedHRAlert,
		unclassifiedAlert: unclassifiedAlert,
		unlinkedIdentity:  unlinkedIdentity,
		unlinkedHR:        unlinkedHR,
		identityCase:      insertScopedCase(t, database, "Identity case", identityAlert),
		hrCase:            insertScopedCase(t, database, "HR case", hrAlert),
		mixedCase:         insertScopedCase(t, database, "Mixed case", mixedIDAlert, mixedHRAlert),
		unclassifiedCase:  insertScopedCase(t, database, "Unclassified case", unclassifiedAlert),
	}
	return fixture
}

func scopedListCaseIDs(t *testing.T, response map[string]any) []string {
	t.Helper()
	items, ok := response["data"].([]any)
	if !ok {
		t.Fatalf("list data = %T, want array", response["data"])
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("list item = %T, want object", item)
		}
		id, _ := entry["id"].(string)
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func scopedListAlertTitles(t *testing.T, response map[string]any) []string {
	t.Helper()
	items, ok := response["data"].([]any)
	if !ok {
		t.Fatalf("alert list data = %T, want array", response["data"])
	}
	titles := make([]string, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("alert item = %T, want object", item)
		}
		title, _ := entry["title"].(string)
		titles = append(titles, title)
	}
	slices.Sort(titles)
	return titles
}

func scopedDecodeList(t *testing.T, router http.Handler, target, token string) map[string]any {
	t.Helper()
	response := get(router, target, "", bearer(token))
	if response.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200: %s", target, response.Code, response.Body)
	}
	var body map[string]any
	decodeJSON(t, response, &body)
	return body
}

func scopedSorted(ids ...string) []string {
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	return sorted
}

func TestActivePolicyScopesCaseReadsAndAggregates(t *testing.T) {
	fixture := newScopedFixture(t)
	router := fixture.router

	tests := []struct {
		name       string
		token      string
		wantCases  []string
		wantCounts int64
	}{
		{
			name:       "identity reader sees only identity",
			token:      fixture.identityToken,
			wantCases:  scopedSorted(fixture.identityCase.ID),
			wantCounts: 1,
		},
		{
			name:       "hr writer sees only hr",
			token:      fixture.hrToken,
			wantCases:  scopedSorted(fixture.hrCase.ID),
			wantCounts: 1,
		},
		{
			name:       "mixed roles combine qualifying tags",
			token:      fixture.bothToken,
			wantCases:  scopedSorted(fixture.identityCase.ID, fixture.hrCase.ID, fixture.mixedCase.ID),
			wantCounts: 3,
		},
		{
			name:       "admin without grants has no ordinary access",
			token:      fixture.adminToken,
			wantCases:  []string{},
			wantCounts: 0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			list := scopedDecodeList(t, router, "/api/v1/cases", test.token)
			if got := scopedListCaseIDs(t, list); !slices.Equal(got, test.wantCases) {
				t.Errorf("case ids = %v, want %v", got, test.wantCases)
			}

			countsResponse := get(router, "/api/v1/cases/counts", "", bearer(test.token))
			if countsResponse.Code != http.StatusOK {
				t.Fatalf("GET counts = %d, want 200: %s", countsResponse.Code, countsResponse.Body)
			}
			var counts cases.Counts
			decodeJSON(t, countsResponse, &counts)
			if counts.Status.Open != test.wantCounts || counts.Status.All != test.wantCounts {
				t.Errorf("counts = %+v, want %d open/all", counts, test.wantCounts)
			}

			histogramResponse := get(router, routerPath("/api/v1/cases/histogram", "from=now-24h&to=now"),
				"", bearer(test.token))
			if histogramResponse.Code != http.StatusOK {
				t.Fatalf("GET histogram = %d, want 200: %s", histogramResponse.Code, histogramResponse.Body)
			}
			var histogram cases.Histogram
			decodeJSON(t, histogramResponse, &histogram)
			var total int64
			for _, bucket := range histogram.Buckets {
				total += bucket.Counts.High + bucket.Counts.Medium + bucket.Counts.Low
			}
			if total != test.wantCounts {
				t.Errorf("histogram total = %d, want %d", total, test.wantCounts)
			}
		})
	}

	t.Run("hidden direct ids and numbers are not found", func(t *testing.T) {
		casesToCheck := []struct {
			name   string
			token  string
			ref    string
			status int
		}{
			{"identity cannot read mixed", fixture.identityToken, fixture.mixedCase.ID, http.StatusNotFound},
			{"hr cannot read mixed", fixture.hrToken, fixture.mixedCase.ID, http.StatusNotFound},
			{"identity cannot read mixed by number", fixture.identityToken, fmt.Sprint(fixture.mixedCase.Number), http.StatusNotFound},
			{"admin cannot read mixed", fixture.adminToken, fixture.mixedCase.ID, http.StatusNotFound},
			{"both cannot read unclassified", fixture.bothToken, fixture.unclassifiedCase.ID, http.StatusNotFound},
			{"both can read mixed", fixture.bothToken, fixture.mixedCase.ID, http.StatusOK},
		}
		for _, test := range casesToCheck {
			t.Run(test.name, func(t *testing.T) {
				response := get(router, "/api/v1/cases/"+test.ref, "", bearer(test.token))
				if response.Code != test.status {
					t.Fatalf("GET case %s = %d, want %d: %s",
						test.ref, response.Code, test.status, response.Body)
				}
				if test.status == http.StatusNotFound && response.Body.Len() > 0 &&
					containsAny(response.Body.String(), fixture.mixedCase.Title, fixture.unclassifiedCase.Title) {
					t.Errorf("hidden case response leaked its title: %s", response.Body)
				}
			})
		}
	})

	t.Run("scope applies before paging", func(t *testing.T) {
		first := scopedDecodeList(t, router,
			"/api/v1/cases?limit=1&status=OPEN&sort=createdAt:asc", fixture.bothToken)
		if len(scopedListCaseIDs(t, first)) != 1 {
			t.Fatalf("first page = %v, want one visible case", first)
		}
		pagination, _ := first["pagination"].(map[string]any)
		nextCursor, _ := pagination["nextCursor"].(string)
		if nextCursor == "" {
			t.Fatal("first page has no cursor, want a second visible page")
		}
		seen := scopedListCaseIDs(t, first)
		cursor := nextCursor
		for cursor != "" {
			page := scopedDecodeList(t, router,
				"/api/v1/cases?limit=1&status=OPEN&sort=createdAt:asc&cursor="+cursor,
				fixture.bothToken)
			seen = append(seen, scopedListCaseIDs(t, page)...)
			pagination, _ = page["pagination"].(map[string]any)
			cursor, _ = pagination["nextCursor"].(string)
		}
		slices.Sort(seen)
		want := scopedSorted(fixture.identityCase.ID, fixture.hrCase.ID, fixture.mixedCase.ID)
		if !slices.Equal(seen, want) {
			t.Errorf("paged visible cases = %v, want %v", seen, want)
		}

		hiddenResponse := get(router, "/api/v1/cases?status=OPEN&limit=50", "", bearer(fixture.identityToken))
		if hiddenResponse.Code != http.StatusOK {
			t.Fatalf("identity list = %d: %s", hiddenResponse.Code, hiddenResponse.Body)
		}
		var hiddenList map[string]any
		decodeJSON(t, hiddenResponse, &hiddenList)
		if got := scopedListCaseIDs(t, hiddenList); !slices.Equal(got, scopedSorted(fixture.identityCase.ID)) {
			t.Errorf("identity list = %v, want only its case", got)
		}
	})
}

func routerPath(base, parameters string) string {
	return base + "?" + parameters
}

func containsAny(haystack string, needles ...string) bool {
	for _, needle := range needles {
		if needle != "" && len(haystack) >= len(needle) &&
			(contains(haystack, needle)) {
			return true
		}
	}
	return false
}

func contains(haystack, needle string) bool {
	for index := 0; index+len(needle) <= len(haystack); index++ {
		if haystack[index:index+len(needle)] == needle {
			return true
		}
	}
	return false
}

func TestActivePolicyScopesAlertsLinkedDataAndEvidence(t *testing.T) {
	fixture := newScopedFixture(t)
	router, database := fixture.router, fixture.database

	// Link recurrence relations across scopes so detail and timeline links can leak.
	if err := database.Exec(
		"UPDATE cases SET previous_case_id = ? WHERE id = ?",
		fixture.hrCase.ID, fixture.identityCase.ID,
	).Error; err != nil {
		t.Fatalf("link hidden previous case: %v", err)
	}
	if err := database.Exec(
		"UPDATE cases SET previous_case_id = ? WHERE id = ?",
		fixture.identityCase.ID, fixture.unclassifiedCase.ID,
	).Error; err != nil {
		t.Fatalf("link hidden child case: %v", err)
	}
	if err := database.Exec(
		"UPDATE alerts SET previous_alert_id = ? WHERE id = ?",
		fixture.unlinkedIdentity, fixture.unlinkedHR,
	).Error; err != nil {
		t.Fatalf("link unlinked alerts: %v", err)
	}

	// Evidence and occurrence rows on visible and hidden alerts.
	runID := insertDetectionRun(t, database, time.Now().UTC().Add(-time.Hour))
	insertOccurrence(t, database, fixture.identityAlert, runID,
		time.Now().UTC().Add(-30*time.Minute), time.Now().UTC().Add(-20*time.Minute),
		time.Now().UTC().Add(-19*time.Minute))
	insertOccurrence(t, database, fixture.mixedIDAlert, runID,
		time.Now().UTC().Add(-30*time.Minute), time.Now().UTC().Add(-20*time.Minute),
		time.Now().UTC().Add(-19*time.Minute))
	insertCaseCachedEvidence(t, database, fixture.identityAlert,
		`{"class_uid":3002,"unmapped":{"marker":"visible"}}`)
	insertCaseEvidence(t, database, fixture.mixedIDAlert)
	insertCaseAlertAddedActivity(t, database, fixture.identityCase.ID, fixture.identityAlert)

	t.Run("alert list applies linked case and own requirements", func(t *testing.T) {
		tests := []struct {
			name       string
			token      string
			wantTitles []string
		}{
			{
				name:       "identity",
				token:      fixture.identityToken,
				wantTitles: scopedSorted("Identity alert", "Unlinked identity alert"),
			},
			{
				name:       "hr",
				token:      fixture.hrToken,
				wantTitles: scopedSorted("HR alert", "Unlinked HR alert"),
			},
			{
				name:       "both",
				token:      fixture.bothToken,
				wantTitles: scopedSorted("Identity alert", "HR alert", "Mixed identity alert", "Mixed HR alert", "Unlinked identity alert", "Unlinked HR alert"),
			},
			{
				name:       "admin without grants",
				token:      fixture.adminToken,
				wantTitles: []string{},
			},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				list := scopedDecodeList(t, router, "/api/v1/alerts?limit=50", test.token)
				if got := scopedListAlertTitles(t, list); !slices.Equal(got, test.wantTitles) {
					t.Errorf("alert titles = %v, want %v", got, test.wantTitles)
				}
			})
		}
	})

	t.Run("direct alert routes hide and scope linked alerts", func(t *testing.T) {
		for _, target := range []string{
			"/api/v1/alerts/" + fixture.hrAlert,
			"/api/v1/alerts/" + fixture.hrAlert + "/occurrences",
			"/api/v1/alerts/" + fixture.hrAlert + "/evidence",
			"/api/v1/alerts/" + fixture.mixedIDAlert,
			"/api/v1/alerts/" + fixture.mixedIDAlert + "/evidence",
		} {
			response := get(router, target, "", bearer(fixture.identityToken))
			if response.Code != http.StatusNotFound {
				t.Errorf("identity GET %s = %d, want 404: %s", target, response.Code, response.Body)
			}
		}

		// HR can see the HR alert directly, but not the identity-tagged sibling
		// alert because their containing case requires both tags.
		response := get(router, "/api/v1/alerts/"+fixture.mixedHRAlert, "", bearer(fixture.hrToken))
		if response.Code != http.StatusNotFound {
			t.Errorf("hr GET mixed HR alert = %d, want 404: %s", response.Code, response.Body)
		}

		visible := get(router, "/api/v1/alerts/"+fixture.identityAlert, "", bearer(fixture.identityToken))
		if visible.Code != http.StatusOK {
			t.Fatalf("identity GET visible alert = %d: %s", visible.Code, visible.Body)
		}
		occurrences := get(router, "/api/v1/alerts/"+fixture.identityAlert+"/occurrences",
			"", bearer(fixture.identityToken))
		if occurrences.Code != http.StatusOK {
			t.Fatalf("identity GET occurrences = %d: %s", occurrences.Code, occurrences.Body)
		}
		evidence := get(router, "/api/v1/alerts/"+fixture.identityAlert+"/evidence",
			"", bearer(fixture.identityToken))
		if evidence.Code != http.StatusOK {
			t.Fatalf("identity GET evidence = %d: %s", evidence.Code, evidence.Body)
		}

		adminVisible := get(router, "/api/v1/alerts/"+fixture.identityAlert, "", bearer(fixture.adminToken))
		if adminVisible.Code != http.StatusNotFound {
			t.Errorf("admin GET alert = %d, want 404: %s", adminVisible.Code, adminVisible.Body)
		}
	})

	t.Run("alert detail filters hidden linked alert ids", func(t *testing.T) {
		response := get(router, "/api/v1/alerts/"+fixture.unlinkedIdentity, "", bearer(fixture.identityToken))
		if response.Code != http.StatusOK {
			t.Fatalf("identity GET detail = %d: %s", response.Code, response.Body)
		}
		var detail struct {
			LinkedAlertIDs []string `json:"linkedAlertIds"`
		}
		decodeJSON(t, response, &detail)
		if len(detail.LinkedAlertIDs) != 0 {
			t.Errorf("identity linkedAlertIds = %v, want hidden HR link omitted", detail.LinkedAlertIDs)
		}

		response = get(router, "/api/v1/alerts/"+fixture.unlinkedIdentity, "", bearer(fixture.bothToken))
		if response.Code != http.StatusOK {
			t.Fatalf("both GET detail = %d: %s", response.Code, response.Body)
		}
		decodeJSON(t, response, &detail)
		if !slices.Equal(detail.LinkedAlertIDs, []string{fixture.unlinkedHR}) {
			t.Errorf("both linkedAlertIds = %v, want %s", detail.LinkedAlertIDs, fixture.unlinkedHR)
		}
	})

	t.Run("case detail omits hidden linked cases and alert count without alert read", func(t *testing.T) {
		response := get(router, "/api/v1/cases/"+fixture.identityCase.ID, "", bearer(fixture.identityToken))
		if response.Code != http.StatusOK {
			t.Fatalf("identity GET detail = %d: %s", response.Code, response.Body)
		}
		var detail struct {
			AlertCount  int64 `json:"alertCount"`
			LinkedCases []struct {
				ID string `json:"id"`
			} `json:"linkedCases"`
		}
		decodeJSON(t, response, &detail)
		if len(detail.LinkedCases) != 0 {
			t.Errorf("identity linkedCases = %v, want hidden links omitted", detail.LinkedCases)
		}
		if detail.AlertCount != 1 {
			t.Errorf("identity alertCount = %d, want 1", detail.AlertCount)
		}

		noAlert := get(router, "/api/v1/cases/"+fixture.identityCase.ID, "", bearer(fixture.noAlertToken))
		if noAlert.Code != http.StatusOK {
			t.Fatalf("no-alert GET detail = %d: %s", noAlert.Code, noAlert.Body)
		}
		decodeJSON(t, noAlert, &detail)
		if detail.AlertCount != 0 {
			t.Errorf("no-alert alertCount = %d, want 0 without alert-read grant", detail.AlertCount)
		}

		both := get(router, "/api/v1/cases/"+fixture.identityCase.ID, "", bearer(fixture.bothToken))
		if both.Code != http.StatusOK {
			t.Fatalf("both GET detail = %d: %s", both.Code, both.Body)
		}
		decodeJSON(t, both, &detail)
		if len(detail.LinkedCases) != 1 || detail.LinkedCases[0].ID != fixture.hrCase.ID {
			t.Errorf("both linkedCases = %v, want only visible HR case", detail.LinkedCases)
		}
	})

	t.Run("case alerts and timeline check alert read before paging", func(t *testing.T) {
		response := get(router, "/api/v1/cases/"+fixture.hrCase.ID+"/alerts", "", bearer(fixture.identityToken))
		if response.Code != http.StatusNotFound {
			t.Errorf("identity GET hidden case alerts = %d, want 404: %s", response.Code, response.Body)
		}
		response = get(router, "/api/v1/cases/"+fixture.hrCase.ID+"/timeline?kind=EVIDENCE", "",
			bearer(fixture.identityToken))
		if response.Code != http.StatusNotFound {
			t.Errorf("identity GET hidden case timeline = %d, want 404: %s", response.Code, response.Body)
		}

		visible := get(router, "/api/v1/cases/"+fixture.identityCase.ID+"/alerts", "",
			bearer(fixture.identityToken))
		if visible.Code != http.StatusOK {
			t.Fatalf("identity GET case alerts = %d: %s", visible.Code, visible.Body)
		}
		timeline := get(router, "/api/v1/cases/"+fixture.identityCase.ID+"/timeline?kind=EVIDENCE", "",
			bearer(fixture.identityToken))
		if timeline.Code != http.StatusOK {
			t.Fatalf("identity GET case timeline evidence = %d: %s", timeline.Code, timeline.Body)
		}

		noAlertAlerts := get(router, "/api/v1/cases/"+fixture.identityCase.ID+"/alerts", "",
			bearer(fixture.noAlertToken))
		if noAlertAlerts.Code != http.StatusForbidden {
			t.Errorf("no-alert GET case alerts = %d, want 403: %s", noAlertAlerts.Code, noAlertAlerts.Body)
		}
		noAlertEvidence := get(router, "/api/v1/cases/"+fixture.identityCase.ID+"/timeline?kind=EVIDENCE",
			"", bearer(fixture.noAlertToken))
		if noAlertEvidence.Code != http.StatusForbidden {
			t.Errorf("no-alert GET timeline evidence = %d, want 403: %s", noAlertEvidence.Code, noAlertEvidence.Body)
		}
		activity := get(router, "/api/v1/cases/"+fixture.identityCase.ID+"/timeline?kind=ACTIVITY",
			"", bearer(fixture.noAlertToken))
		if activity.Code != http.StatusOK {
			t.Fatalf("no-alert GET activity = %d: %s", activity.Code, activity.Body)
		}
		if contains(activity.Body.String(), fixture.identityAlert) {
			t.Errorf("activity timeline leaked hidden alert id without alert read: %s", activity.Body)
		}
	})

	t.Run("mixed case evidence is hidden from partial readers", func(t *testing.T) {
		response := get(router, "/api/v1/cases/"+fixture.mixedCase.ID+"/timeline?kind=EVIDENCE",
			"", bearer(fixture.hrToken))
		if response.Code != http.StatusNotFound {
			t.Errorf("hr GET mixed timeline = %d, want 404: %s", response.Code, response.Body)
		}
		response = get(router, "/api/v1/alerts/"+fixture.mixedIDAlert+"/evidence",
			"", bearer(fixture.hrToken))
		if response.Code != http.StatusNotFound {
			t.Errorf("hr GET mixed alert evidence = %d, want 404: %s", response.Code, response.Body)
		}
		response = get(router, "/api/v1/alerts/"+fixture.mixedIDAlert+"/evidence",
			"", bearer(fixture.bothToken))
		if response.Code != http.StatusOK {
			t.Fatalf("both GET mixed alert evidence = %d: %s", response.Code, response.Body)
		}
	})
}

func insertCaseAlertAddedActivity(t *testing.T, db *gorm.DB, caseID, alertID string) {
	t.Helper()
	if err := db.Exec(`
		INSERT INTO audit_events (event_name, event_category, event_outcome, actor_type,
		                          target_type, target_id, action, changes)
		VALUES ('simple_siem.case.alert_added', 'CASE', 'SUCCESS', 'SYSTEM', 'CASE', ?, 'add_alert', ?::jsonb)`,
		caseID, fmt.Sprintf(`{"alertId":%q}`, alertID),
	).Error; err != nil {
		t.Fatalf("insert alert added activity: %v", err)
	}
}

func TestActivePolicyWritesBulkAndRevocation(t *testing.T) {
	fixture := newScopedFixture(t)
	router, database := fixture.router, fixture.database

	loadState := func(caseID string) caseState {
		t.Helper()
		var state caseState
		if err := database.Raw(`
			SELECT status, assignee_user_id::text AS assignee_user_id, version
			FROM cases WHERE id = ?`, caseID).Scan(&state).Error; err != nil {
			t.Fatalf("load case state: %v", err)
		}
		return state
	}

	t.Run("assign requires actor and target visibility", func(t *testing.T) {
		before := loadState(fixture.mixedCase.ID)
		response := caseRequest(router, http.MethodPatch, "/api/v1/cases/"+fixture.mixedCase.ID,
			fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, fixture.bothUserID, before.Version),
			fixture.bothToken)
		if response.Code != http.StatusForbidden {
			t.Fatalf("mixed assign by mixed reader = %d, want 403: %s", response.Code, response.Body)
		}
		if after := loadState(fixture.mixedCase.ID); after != before {
			t.Errorf("denied assign changed case: %+v, want %+v", after, before)
		}

		before = loadState(fixture.hrCase.ID)
		response = caseRequest(router, http.MethodPatch, "/api/v1/cases/"+fixture.hrCase.ID,
			fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, fixture.identityUserID, before.Version),
			fixture.hrToken)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("assign to invisible target = %d, want 400: %s", response.Code, response.Body)
		}
		if after := loadState(fixture.hrCase.ID); after != before {
			t.Errorf("invalid assignee changed case: %+v, want %+v", after, before)
		}

		response = caseRequest(router, http.MethodPatch, "/api/v1/cases/"+fixture.mixedCase.ID,
			fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, fixture.bothUserID, before.Version),
			fixture.hrToken)
		if response.Code != http.StatusNotFound {
			t.Fatalf("hidden assign = %d, want 404: %s", response.Code, response.Body)
		}

		before = loadState(fixture.hrCase.ID)
		response = caseRequest(router, http.MethodPatch, "/api/v1/cases/"+fixture.hrCase.ID,
			fmt.Sprintf(`{"assigneeId":%q,"version":%d}`, fixture.bothUserID, before.Version),
			fixture.hrToken)
		if response.Code != http.StatusOK {
			t.Fatalf("visible assign with visible target = %d, want 200: %s", response.Code, response.Body)
		}
	})

	t.Run("close requires every required tag close grant", func(t *testing.T) {
		before := loadState(fixture.mixedCase.ID)
		response := caseRequest(router, http.MethodPost, "/api/v1/cases/"+fixture.mixedCase.ID+"/close",
			fmt.Sprintf(`{"outcome":"ACCEPTED","closureReason":"OTHER","conclusion":"Denied.","version":%d}`,
				before.Version), fixture.bothToken)
		if response.Code != http.StatusForbidden {
			t.Fatalf("mixed close = %d, want 403: %s", response.Code, response.Body)
		}
		if after := loadState(fixture.mixedCase.ID); after != before {
			t.Errorf("denied close changed case: %+v, want %+v", after, before)
		}

		response = caseRequest(router, http.MethodPost, "/api/v1/cases/"+fixture.mixedCase.ID+"/close",
			fmt.Sprintf(`{"outcome":"ACCEPTED","closureReason":"OTHER","conclusion":"Allowed.","version":%d}`,
				before.Version), fixture.hrToken)
		if response.Code != http.StatusNotFound {
			t.Fatalf("hidden close = %d, want 404: %s", response.Code, response.Body)
		}

		hrState := loadState(fixture.hrCase.ID)
		response = caseRequest(router, http.MethodPost, "/api/v1/cases/"+fixture.hrCase.ID+"/close",
			fmt.Sprintf(`{"outcome":"ACCEPTED","closureReason":"OTHER","conclusion":"Allowed.","version":%d}`,
				hrState.Version), fixture.hrToken)
		if response.Code != http.StatusOK {
			t.Fatalf("visible close = %d, want 200: %s", response.Code, response.Body)
		}
	})

	t.Run("bulk conflict details never reveal hidden cases", func(t *testing.T) {
		hiddenStale := insertScopedCase(t, database, "Hidden stale mixed")
		hiddenMixedAlert := insertScopedAlert(t, database, "Hidden stale mixed alert",
			[]string{"identity", "hr"}, false, nil)
		hiddenStale.AlertIDs = []string{hiddenMixedAlert}
		if err := database.Exec(
			"INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)",
			hiddenStale.ID, hiddenMixedAlert,
		).Error; err != nil {
			t.Fatalf("link hidden stale alert: %v", err)
		}
		if err := database.Exec("UPDATE cases SET version = 5 WHERE id = ?", hiddenStale.ID).Error; err != nil {
			t.Fatalf("bump hidden stale version: %v", err)
		}
		visibleStale := insertScopedCase(t, database, "Visible stale hr")
		visibleAlert := insertScopedAlert(t, database, "Visible stale HR alert",
			[]string{"hr"}, false, nil)
		if err := database.Exec(
			"INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)",
			visibleStale.ID, visibleAlert,
		).Error; err != nil {
			t.Fatalf("link visible stale alert: %v", err)
		}
		if err := database.Exec("UPDATE cases SET version = 5 WHERE id = ?", visibleStale.ID).Error; err != nil {
			t.Fatalf("bump visible stale version: %v", err)
		}
		missingID := newTestUUID()

		body := fmt.Sprintf(
			`{"cases":[{"id":%q,"version":4},{"id":%q,"version":4},{"id":%q,"version":1}],`+
				`"outcome":"ACCEPTED","closureReason":"OTHER","conclusion":"Bulk close."}`,
			hiddenStale.ID, visibleStale.ID, missingID)
		response := caseRequest(router, http.MethodPost, "/api/v1/cases/bulk-close", body, fixture.hrToken)
		if response.Code != http.StatusOK {
			t.Fatalf("bulk close = %d, want 200: %s", response.Code, response.Body)
		}
		var payload struct {
			Results []struct {
				CaseID string `json:"caseId"`
				Status string `json:"status"`
				Case   *struct {
					Title   string `json:"title"`
					Version int    `json:"version"`
				} `json:"case"`
			} `json:"results"`
		}
		decodeJSON(t, response, &payload)
		if len(payload.Results) != 3 {
			t.Fatalf("results = %+v, want 3", payload.Results)
		}
		if payload.Results[0].Status != cases.BulkStatusNotFound || payload.Results[0].Case != nil {
			t.Errorf("hidden conflict result = %+v, want NOT_FOUND with no summary", payload.Results[0])
		}
		if payload.Results[1].Status != cases.BulkStatusVersionConflict ||
			payload.Results[1].Case == nil || payload.Results[1].Case.Title != visibleStale.Title {
			t.Errorf("visible conflict result = %+v, want VERSION_CONFLICT with visible summary",
				payload.Results[1])
		}
		if payload.Results[2].Status != cases.BulkStatusNotFound || payload.Results[2].Case != nil {
			t.Errorf("missing result = %+v, want NOT_FOUND with no summary", payload.Results[2])
		}
		if got := loadState(hiddenStale.ID); got.Version != 5 || got.Status != cases.StatusOpen {
			t.Errorf("hidden stale case changed: %+v", got)
		}

		mixedBefore := loadState(fixture.mixedCase.ID)
		mixedBody := fmt.Sprintf(
			`{"cases":[{"id":%q,"version":%d}],"outcome":"ACCEPTED","closureReason":"OTHER","conclusion":"Bulk close."}`,
			fixture.mixedCase.ID, mixedBefore.Version)
		response = caseRequest(router, http.MethodPost, "/api/v1/cases/bulk-close", mixedBody, fixture.bothToken)
		if response.Code != http.StatusOK {
			t.Fatalf("mixed bulk close = %d, want 200: %s", response.Code, response.Body)
		}
		decodeJSON(t, response, &payload)
		if len(payload.Results) != 1 || payload.Results[0].Status != cases.BulkStatusForbidden ||
			payload.Results[0].Case != nil {
			t.Errorf("mixed bulk close result = %+v, want FORBIDDEN without summary", payload.Results)
		}
		if after := loadState(fixture.mixedCase.ID); after != mixedBefore {
			t.Errorf("forbidden bulk close changed case: %+v, want %+v", after, mixedBefore)
		}
	})

	t.Run("cross-session revocation applies on the next request", func(t *testing.T) {
		secondToken := loginTokenFor(t, router, scopedBothEmail, scopedPassword)
		for _, token := range []string{fixture.bothToken, secondToken} {
			response := get(router, "/api/v1/cases/"+fixture.mixedCase.ID, "", bearer(token))
			if response.Code != http.StatusOK {
				t.Fatalf("before revocation GET mixed = %d, want 200: %s", response.Code, response.Body)
			}
		}

		removeScopedGrants(t, database, "READ_ONLY", "identity")

		for index, token := range []string{fixture.bothToken, secondToken} {
			response := get(router, "/api/v1/cases/"+fixture.mixedCase.ID, "", bearer(token))
			if response.Code != http.StatusNotFound {
				t.Errorf("session %d after revocation GET mixed = %d, want 404: %s",
					index, response.Code, response.Body)
			}
			response = get(router, "/api/v1/cases/"+fixture.mixedCase.ID+"/alerts", "", bearer(token))
			if response.Code != http.StatusNotFound {
				t.Errorf("session %d after revocation case alerts = %d, want 404: %s",
					index, response.Code, response.Body)
			}
			response = get(router, "/api/v1/cases/"+fixture.mixedCase.ID+"/timeline?kind=EVIDENCE", "",
				bearer(token))
			if response.Code != http.StatusNotFound {
				t.Errorf("session %d after revocation timeline = %d, want 404: %s",
					index, response.Code, response.Body)
			}
			response = get(router, "/api/v1/alerts/"+fixture.mixedIDAlert, "", bearer(token))
			if response.Code != http.StatusNotFound {
				t.Errorf("session %d after revocation GET mixed alert = %d, want 404: %s",
					index, response.Code, response.Body)
			}
			list := scopedDecodeList(t, router, "/api/v1/cases?limit=50", token)
			ids := scopedListCaseIDs(t, list)
			if slices.Contains(ids, fixture.mixedCase.ID) {
				t.Errorf("session %d after revocation list still has mixed case: %v", index, ids)
			}
			alertsList := scopedDecodeList(t, router, "/api/v1/alerts?limit=50", token)
			titles := scopedListAlertTitles(t, alertsList)
			if slices.Contains(titles, "Mixed identity alert") || slices.Contains(titles, "Identity alert") {
				t.Errorf("session %d after revocation alerts still expose identity alerts: %v", index, titles)
			}
			countsResponse := get(router, "/api/v1/cases/counts", "", bearer(token))
			if countsResponse.Code != http.StatusOK {
				t.Fatalf("session %d counts = %d: %s", index, countsResponse.Code, countsResponse.Body)
			}
			var counts cases.Counts
			decodeJSON(t, countsResponse, &counts)
			if counts.Status.Open != 1 {
				t.Errorf("session %d counts after revocation open = %d, want only hr case 1",
					index, counts.Status.Open)
			}
		}
	})
}

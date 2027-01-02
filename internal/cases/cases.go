package cases

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/outbox"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"gorm.io/gorm"
)

var _ alerts.CaseHooks = (*Service)(nil)

// AlertCreated opens the case for a new alert, links the alert, assigns the
// case when someone is on call, and records the audit and outbox events, all
// in the caller's transaction.
func (service *Service) AlertCreated(ctx context.Context, tx *gorm.DB, alert alerts.NewAlert) (alerts.CaseOutcome, error) {
	if !validSeverity(alert.Severity) {
		return alerts.CaseOutcome{}, fmt.Errorf("%w: %q", ErrInvalidSeverity, alert.Severity)
	}

	database := tx.WithContext(ctx)

	state, err := access.LockPolicy(database)
	if err != nil {
		return alerts.CaseOutcome{}, err
	}
	scopeActive := state == access.PolicyStateActive
	var alertSnapshot access.Snapshot
	if scopeActive {
		alertSnapshot, err = loadAlertAccessSnapshot(database, alert.ID)
		if err != nil {
			return alerts.CaseOutcome{}, err
		}
	}

	guardrailTripped, err := service.recordCaseOpened(database, alert.DetectionID)
	if err != nil {
		return alerts.CaseOutcome{}, err
	}

	recurrence, err := recurrenceSourceFor(database, alert.PreviousAlertID)
	if err != nil {
		return alerts.CaseOutcome{}, err
	}

	assigneeID := recurrenceAssignee(recurrence)
	if assigneeID != "" && scopeActive {
		allowed, allowErr := access.Allows(ctx, database, assigneeID, alertSnapshot, access.ActionCaseWrite)
		if allowErr != nil {
			return alerts.CaseOutcome{}, allowErr
		}
		if !allowed {
			assigneeID = ""
		}
	}
	inheritedAssignee := assigneeID != ""
	if !inheritedAssignee {
		assigneeID, err = service.assignOnCall(ctx, database, scopeActive, alertSnapshot)
		if err != nil {
			return alerts.CaseOutcome{}, err
		}
	}
	var assignee *string
	if assigneeID != "" {
		assignee = &assigneeID
	}

	title := normalizeTitle(alert.Title, alert.DetectionID)
	var previousCaseID any
	if recurrence != nil {
		previousCaseID = recurrence.CaseID
	}
	var created caseRow
	err = database.Raw(`
		INSERT INTO cases (title, severity, detection_id, first_event_at, last_event_at,
		                   assignee_user_id, previous_case_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		RETURNING id::text AS id, case_number`,
		title, string(alert.Severity), alert.DetectionID, alert.FirstEventAt, alert.LastEventAt,
		assignee, previousCaseID,
	).Scan(&created).Error
	if err != nil {
		return alerts.CaseOutcome{}, fmt.Errorf("open case: %w", err)
	}

	if assigneeID != "" && !inheritedAssignee {
		if err := database.Exec(
			"UPDATE on_call_rotation SET last_user_id = ? WHERE id = 1", assigneeID,
		).Error; err != nil {
			return alerts.CaseOutcome{}, fmt.Errorf("advance on-call rotation: %w", err)
		}
	}

	if err := database.Create(&caseAlertRow{CaseID: created.ID, AlertID: alert.ID}).Error; err != nil {
		return alerts.CaseOutcome{}, fmt.Errorf("link alert %s to case %s: %w", alert.ID, created.ID, err)
	}

	link := service.caseLink(created.CaseNumber)

	createdEvent := systemCaseAuditEvent(created.ID, eventCaseCreated, "create")
	if err := audit.Record(database, createdEvent); err != nil {
		return alerts.CaseOutcome{}, err
	}
	addedEvent := systemCaseAuditEvent(created.ID, eventCaseAlertAdded, "add_alert")
	addedEvent.Changes = map[string]any{"alertId": alert.ID}
	if err := audit.Record(database, addedEvent); err != nil {
		return alerts.CaseOutcome{}, err
	}
	if recurrence != nil {
		linkedEvent := systemCaseAuditEvent(created.ID, eventCaseRecurrenceLinked, "link_recurrence")
		linkedEvent.Changes = map[string]any{"previousCaseId": recurrence.CaseID}
		if err := audit.Record(database, linkedEvent); err != nil {
			return alerts.CaseOutcome{}, err
		}
	}
	if assigneeID != "" {
		assignedEvent := systemCaseAuditEvent(created.ID, eventCaseAssigned, "assign")
		assignedEvent.Changes = map[string]any{"assigneeId": assigneeID, "onCall": true}
		if inheritedAssignee {
			assignedEvent.Changes = map[string]any{"assigneeId": assigneeID, "recurrence": true}
		}
		if err := audit.Record(database, assignedEvent); err != nil {
			return alerts.CaseOutcome{}, err
		}
	}

	createdPayload := map[string]any{
		"caseId":         created.ID,
		"caseNumber":     created.CaseNumber,
		"title":          title,
		"severity":       string(alert.Severity),
		"detectionId":    alert.DetectionID,
		"alertId":        alert.ID,
		"link":           link,
		"previousCaseId": previousCaseID,
	}
	if err := outbox.Record(database, detectionEvent(outbox.TypeCaseCreated, created.ID, createdPayload)); err != nil {
		return alerts.CaseOutcome{}, err
	}
	if assigneeID != "" {
		assignedPayload := map[string]any{
			"caseId":     created.ID,
			"caseNumber": created.CaseNumber,
			"assigneeId": assigneeID,
			"onCall":     true,
			"link":       link,
		}
		if inheritedAssignee {
			assignedPayload["onCall"] = false
			assignedPayload["recurrence"] = true
			assignedPayload["previousCaseId"] = recurrence.CaseID
		}
		if err := outbox.Record(database, detectionEvent(outbox.TypeCaseAssigned, created.ID, assignedPayload)); err != nil {
			return alerts.CaseOutcome{}, err
		}
	}

	return alerts.CaseOutcome{GuardrailTripped: guardrailTripped}, nil
}

// EvidenceAdded moves the case of a retriggered alert forward. It changes
// nothing for a closed case.
func (service *Service) EvidenceAdded(ctx context.Context, tx *gorm.DB, alertID string, lastEventAt time.Time, added int) error {
	database := tx.WithContext(ctx)

	var updated caseRow
	err := database.Raw(`
		UPDATE cases
		SET last_event_at = greatest(cases.last_event_at, ?),
		    first_event_at = least(cases.first_event_at, alerts.first_event_at),
		    last_activity_at = greatest(cases.last_activity_at, clock_timestamp()),
		    updated_at = now()
		FROM case_alerts
		JOIN alerts ON alerts.id = case_alerts.alert_id
		WHERE case_alerts.case_id = cases.id AND case_alerts.alert_id = ?
		  AND cases.status <> 'CLOSED'
		RETURNING cases.id::text AS id, cases.case_number`, lastEventAt, alertID).Scan(&updated).Error
	if err != nil {
		return fmt.Errorf("update case evidence: %w", err)
	}
	// No row means the alert has no case or a closed case; neither may fail the run.
	if updated.ID == "" {
		return nil
	}

	return outbox.Record(database, detectionEvent(outbox.TypeCaseEvidenceAdded, updated.ID, map[string]any{
		"caseId":     updated.ID,
		"caseNumber": updated.CaseNumber,
		"alertId":    alertID,
		"added":      added,
		"link":       service.caseLink(updated.CaseNumber),
	}))
}

// recordCaseOpened counts this detection's cases in the current hour and
// reports every case past the limit. Pipeline switches only an ENABLED
// detection, so a repeat report is harmless and re-shadows one an operator
// re-enabled within the hour.
func (service *Service) recordCaseOpened(database *gorm.DB, detectionID string) (bool, error) {
	var casesOpened int
	err := database.Raw(`
		INSERT INTO detection_guardrails (detection_id, hour_bucket, cases_opened)
		VALUES (?, date_trunc('hour', ?::timestamptz), 1)
		ON CONFLICT (detection_id, hour_bucket)
		DO UPDATE SET cases_opened = detection_guardrails.cases_opened + 1
		RETURNING cases_opened`, detectionID, service.now()).Scan(&casesOpened).Error
	if err != nil {
		return false, fmt.Errorf("count detection cases: %w", err)
	}
	return casesOpened > service.maxCasesPerHour, nil
}

// recurrenceSourceFor reads the closed case a recurrence alert links to, or
// nil when the previous alert has no closed case.
func recurrenceSourceFor(database *gorm.DB, previousAlertID *string) (*recurrenceSource, error) {
	if previousAlertID == nil {
		return nil, nil
	}
	var source recurrenceSource
	err := database.Raw(`
		SELECT cases.id::text AS case_id,
		       cases.assignee_user_id::text AS assignee_user_id,
		       EXISTS (
		           SELECT 1 FROM users
		           JOIN user_roles ON user_roles.user_id = users.id
		           JOIN role_permissions ON role_permissions.role_name = user_roles.role_name
		           WHERE users.id = cases.assignee_user_id AND users.status = 'ACTIVE'
		             AND role_permissions.permission = 'case:write'
		       ) AS assignee_active
		FROM case_alerts JOIN cases ON cases.id = case_alerts.case_id
		WHERE case_alerts.alert_id = ? AND cases.status = 'CLOSED'`, *previousAlertID).Scan(&source).Error
	if err != nil {
		return nil, fmt.Errorf("read recurrence source: %w", err)
	}
	if source.CaseID == "" {
		return nil, nil
	}
	return &source, nil
}

// recurrenceAssignee returns the assignee a recurrence inherits, or "" when
// the closed case has none or they cannot take work.
func recurrenceAssignee(source *recurrenceSource) string {
	if source == nil || source.AssigneeUserID == nil || !source.AssigneeActive {
		return ""
	}
	return *source.AssigneeUserID
}

// assignOnCall picks the next on-call user, or "" when nobody can take the
// case. The rotation row is locked only when there is someone to assign, so an
// alert with nobody on call does not serialize case creation.
func (service *Service) assignOnCall(
	ctx context.Context, database *gorm.DB, scopeActive bool, snapshot access.Snapshot,
) (string, error) {
	candidates, err := eligibleOnCallCandidates(ctx, database, scopeActive, snapshot)
	if err != nil {
		return "", err
	}
	if len(candidates) == 0 {
		return "", nil
	}

	var lastUserID *string
	err = database.Raw(
		"SELECT last_user_id::text AS last_user_id FROM on_call_rotation WHERE id = 1 FOR UPDATE",
	).Scan(&lastUserID).Error
	if err != nil {
		return "", fmt.Errorf("lock on-call rotation: %w", err)
	}

	candidates, err = eligibleOnCallCandidates(ctx, database, scopeActive, snapshot)
	if err != nil {
		return "", err
	}
	return pickOnCallUser(candidates, lastUserID), nil
}

func eligibleOnCallCandidates(
	ctx context.Context, database *gorm.DB, scopeActive bool, snapshot access.Snapshot,
) ([]string, error) {
	candidates, err := onCallCandidates(database)
	if err != nil || !scopeActive {
		return candidates, err
	}
	eligible := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		allowed, allowErr := access.Allows(ctx, database, candidate, snapshot, access.ActionCaseWrite)
		if allowErr != nil {
			return nil, allowErr
		}
		if allowed {
			eligible = append(eligible, candidate)
		}
	}
	return eligible, nil
}

func loadAlertAccessSnapshot(database *gorm.DB, alertID string) (access.Snapshot, error) {
	var row struct {
		Classification string `gorm:"column:access_classification"`
		Tags           string `gorm:"column:access_tags"`
	}
	err := database.Raw(
		"SELECT access_classification, access_tags::text AS access_tags FROM alerts WHERE id = ?", alertID,
	).Scan(&row).Error
	if err != nil {
		return access.Snapshot{}, fmt.Errorf("load alert access snapshot: %w", err)
	}
	if row.Classification == "" {
		return access.Snapshot{}, ErrCaseNotFound
	}
	var tags []string
	if err := json.Unmarshal([]byte(row.Tags), &tags); err != nil {
		return access.Snapshot{}, fmt.Errorf("decode alert access tags: %w", err)
	}
	return access.Snapshot{Classification: access.Classification(row.Classification), Tags: tags}, nil
}

// onCallCandidates lists the active on-call users who can take a case,
// ordered by id.
func onCallCandidates(database *gorm.DB) ([]string, error) {
	var candidates []string
	err := database.Raw(`
		SELECT users.id::text AS id
		FROM users
		JOIN user_roles ON user_roles.user_id = users.id
		JOIN role_permissions ON role_permissions.role_name = user_roles.role_name
		WHERE users.status = 'ACTIVE' AND users.on_call
		  AND role_permissions.permission = 'case:write'
		GROUP BY users.id
		ORDER BY users.id`).Scan(&candidates).Error
	if err != nil {
		return nil, fmt.Errorf("read on-call users: %w", err)
	}
	return candidates, nil
}

// pickOnCallUser picks the first candidate after lastUserID, or the first
// candidate when the rotation has reached its end.
func pickOnCallUser(candidates []string, lastUserID *string) string {
	for _, candidate := range candidates {
		if lastUserID == nil || candidate > *lastUserID {
			return candidate
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

// normalizeTitle trims the alert summary and cuts it to the column's 500 runes
// on a rune boundary. An empty title falls back to the detection, so a bad
// summary never rolls an alert back.
func normalizeTitle(title, detectionID string) string {
	title = strings.TrimSpace(title)
	if runes := []rune(title); len(runes) > maxTitleRunes {
		title = string(runes[:maxTitleRunes])
	}
	if title == "" {
		return "Alert from " + detectionID
	}
	return title
}

// caseLink is the console URL of a case.
func (service *Service) caseLink(caseNumber int64) string {
	return service.publicURL + "/cases/" + strconv.FormatInt(caseNumber, 10)
}

// systemCaseAuditEvent fills the fields every alert-driven case audit event
// shares.
func systemCaseAuditEvent(caseID, name, action string) audit.Event {
	return audit.Event{
		EventName:     name,
		EventCategory: "CASE",
		EventOutcome:  "SUCCESS",
		ActorType:     "SYSTEM",
		TargetType:    "CASE",
		TargetID:      caseID,
		Action:        action,
	}
}

// detectionEvent builds the event every alert-driven case write records.
func detectionEvent(eventType, caseID string, payload map[string]any) outbox.Event {
	return outbox.Event{
		Type:      eventType,
		Version:   1,
		Actor:     outbox.Actor{Type: outbox.ActorSystem, ID: detectionEngineActorID},
		SubjectID: caseID,
		Payload:   payload,
	}
}

// validStatuses, validSeverities, and validOutcomes are the enum allowlists
// of every case read.
var (
	validStatuses = map[string]struct{}{
		StatusOpen: {}, StatusInProgress: {}, StatusClosed: {},
	}
	validSeverities = map[string]struct{}{
		string(alerts.SeverityLow): {}, string(alerts.SeverityMedium): {}, string(alerts.SeverityHigh): {},
	}
	validOutcomes = map[string]struct{}{OutcomeMalicious: {}, OutcomeAccepted: {}}
)

// statusLiterals renders each allowlisted status as the SQL literal the list
// binds instead of a parameter.
var statusLiterals = map[string]string{
	StatusOpen:       "'" + StatusOpen + "'",
	StatusInProgress: "'" + StatusInProgress + "'",
	StatusClosed:     "'" + StatusClosed + "'",
}

// transitionAllowed reports whether the table moves from to to by trigger.
func transitionAllowed(from, to, trigger string) bool {
	return slices.Contains(transitions, Transition{From: from, To: to, Trigger: trigger})
}

// timeFieldColumns maps the contract's time field names to columns. Only a
// value found here may reach a query.
var timeFieldColumns = map[string]string{
	TimeFieldLastEventAt:  "cases.last_event_at",
	TimeFieldFirstEventAt: "cases.first_event_at",
	TimeFieldCreatedAt:    "cases.created_at",
	TimeFieldClosedAt:     "cases.closed_at",
}

// sortOrders and sortKeysets are the only ORDER BY fragments the list uses.
var (
	sortOrders = map[string]string{
		SortLastEventAtDesc: "cases.last_event_at DESC, cases.id DESC",
		SortCreatedAtAsc:    "cases.created_at ASC, cases.id ASC",
	}
	sortKeysets = map[string]string{
		SortLastEventAtDesc: "(cases.last_event_at, cases.id) < (?, ?)",
		SortCreatedAtAsc:    "(cases.created_at, cases.id) > (?, ?)",
	}
)

// caseSummaryColumns are the columns of one case list item.
const caseSummaryColumns = `
	cases.id::text AS id,
	cases.case_number,
	cases.title,
	cases.status,
	cases.severity,
	cases.outcome,
	cases.closure_reason,
	cases.assignee_user_id::text AS assignee_user_id,
	assignee.display_name AS assignee_display_name,
	cases.first_event_at,
	cases.last_event_at,
	cases.created_at,
	cases.last_activity_at,
	cases.closed_at,
	cases.version`

// selectCaseSummary is the read of one case list item with its assignee.
const selectCaseSummary = `
	SELECT ` + caseSummaryColumns + `
	FROM cases
	LEFT JOIN users AS assignee ON assignee.id = cases.assignee_user_id`

// invalid builds a ValidationError for a request parameter.
func invalid(parameter, format string, args ...any) ValidationError {
	return ValidationError{Parameter: parameter, Message: fmt.Sprintf(format, args...)}
}

// ValidateListFilter rejects filter values outside the list contract's bounds.
// The service normalizes a filter before validating it; a nil limit is absent
// and takes the default.
func ValidateListFilter(filter ListFilter) error {
	if err := validateFilterValues(filter); err != nil {
		return err
	}
	if _, err := paging.NormalizeLimit(filter.Limit); err != nil {
		return err
	}
	return nil
}

// validateFilterValues checks every filter value every case read accepts.
func validateFilterValues(filter ListFilter) error {
	lists := []struct {
		parameter string
		values    []string
	}{
		{"status", filter.Statuses},
		{"assignee", filter.AssigneeIDs},
		{"severity", filter.Severities},
		{"detection", filter.DetectionIDs},
		{"outcome", filter.Outcomes},
	}
	for _, list := range lists {
		if err := paging.ValidateValues(list.parameter, list.values); err != nil {
			return err
		}
	}

	for _, status := range filter.Statuses {
		if _, ok := validStatuses[status]; !ok {
			return invalid("status", "status %q is not OPEN, IN_PROGRESS, or CLOSED", status)
		}
	}
	switch filter.Scope {
	case "", ScopeMine, ScopeUnassigned, ScopeAll:
	default:
		return invalid("scope", "scope %q is not mine, unassigned, or all", filter.Scope)
	}
	for _, assigneeID := range filter.AssigneeIDs {
		if !audit.ValidID(assigneeID) {
			return invalid("assignee", "assignee ids must be UUIDs")
		}
	}
	for _, severity := range filter.Severities {
		if _, ok := validSeverities[severity]; !ok {
			return invalid("severity", "severity %q is not LOW, MEDIUM, or HIGH", severity)
		}
	}
	for _, detectionID := range filter.DetectionIDs {
		if !config.ValidDetectionID(detectionID) {
			return invalid("detection", "detection %q is not a detection id", detectionID)
		}
	}
	for _, outcome := range filter.Outcomes {
		if _, ok := validOutcomes[outcome]; !ok {
			return invalid("outcome", "outcome %q is not MALICIOUS or ACCEPTED", outcome)
		}
	}

	query, err := paging.NormalizeQuery(filter.Query)
	if err != nil {
		return err
	}
	if paging.AllDigits(query) {
		if _, err := strconv.ParseInt(query, 10, 64); err != nil {
			return invalid("q", "the case number is too large")
		}
	}

	if filter.TimeField != "" {
		if _, ok := timeFieldColumns[filter.TimeField]; !ok {
			return invalid("timeField", "timeField %q is not supported", filter.TimeField)
		}
	}
	if filter.Sort != "" {
		if _, ok := sortOrders[filter.Sort]; !ok {
			return invalid("sort", "sort %q is not supported", filter.Sort)
		}
	}
	if filter.From != nil && filter.To != nil && !filter.From.Before(*filter.To) {
		return invalid("from", "from must be before to")
	}
	return nil
}

// normalizeFilter applies the contract's defaults. Query stays exactly as sent
// so validateFilterValues still rejects a whitespace-only search; callers trim
// it after validation.
func normalizeFilter(filter ListFilter) ListFilter {
	if filter.Scope == "" {
		filter.Scope = ScopeAll
	}
	if filter.TimeField == "" {
		filter.TimeField = TimeFieldLastEventAt
	}
	if filter.Sort == "" {
		filter.Sort = SortLastEventAtDesc
	}
	if filter.Limit == nil {
		limit := DefaultListLimit
		filter.Limit = &limit
	}
	return filter
}

// List returns one page of cases matching filter, newest last event first by
// default.
func (service *Service) List(ctx context.Context, actorUserID string, filter ListFilter) (CasePage, error) {
	filter = normalizeFilter(filter)
	if err := ValidateListFilter(filter); err != nil {
		return CasePage{}, err
	}
	scope, err := access.LoadScope(ctx, service.database, actorUserID)
	if err != nil {
		return CasePage{}, err
	}
	filter.Query = strings.TrimSpace(filter.Query)
	filterHash := listFilterHash(filter, actorUserID)
	limit := *filter.Limit

	var key *paging.CursorKey
	if filter.Cursor != "" {
		decoded, err := paging.ParseCursor(filter.Cursor, filterHash, audit.ValidID)
		if err != nil {
			return CasePage{}, err
		}
		key = &decoded
	}

	query, arguments, err := listQueryForScope(filter, actorUserID, key, scope)
	if err != nil {
		return CasePage{}, err
	}

	var rows []summaryRow
	if err := service.database.WithContext(ctx).Raw(query, arguments...).Scan(&rows).Error; err != nil {
		return CasePage{}, fmt.Errorf("list cases: %w", err)
	}

	rows, nextCursor := paging.TrimPage(rows, limit, filterHash, func(row summaryRow) (time.Time, string) {
		return row.sortValue(filter.Sort), row.ID
	})
	page := CasePage{Items: make([]CaseSummary, 0, len(rows)), NextCursor: nextCursor, Limit: limit}
	for _, row := range rows {
		page.Items = append(page.Items, row.summary())
	}
	return page, nil
}

// listQuery builds the PREVIEW statement and arguments of one case list page.
func listQuery(filter ListFilter, actorUserID string, key *paging.CursorKey) (string, []any, error) {
	return listQueryForScope(filter, actorUserID, key, access.ActorScope{})
}

func listQueryForScope(
	filter ListFilter, actorUserID string, key *paging.CursorKey, scope access.ActorScope,
) (string, []any, error) {
	conditions, arguments, err := caseConditionsForScope(filter, actorUserID, scope)
	if err != nil {
		return "", nil, err
	}
	if key != nil {
		conditions = append(conditions, sortKeysets[filter.Sort])
		arguments = append(arguments, key.SortValue, key.ID)
	}
	arguments = append(arguments, *filter.Limit+1)
	return selectCaseSummary + where(conditions) + " ORDER BY " + sortOrders[filter.Sort] + " LIMIT ?", arguments, nil
}

// caseConditionsForScope builds the WHERE conditions every case read shares.
func caseConditionsForScope(
	filter ListFilter, actorUserID string, scope access.ActorScope,
) ([]string, []any, error) {
	conditions := make([]string, 0, 9)
	arguments := make([]any, 0, 10)

	if len(filter.Statuses) > 0 {
		literals := make([]string, len(filter.Statuses))
		for index, status := range filter.Statuses {
			literal, ok := statusLiterals[status]
			if !ok {
				return nil, nil, invalid("status", "status %q is not OPEN, IN_PROGRESS, or CLOSED", status)
			}
			literals[index] = literal
		}
		// Partial indexes need the status predicate as a literal under generic plans.
		conditions = append(conditions, "cases.status IN ("+strings.Join(literals, ", ")+")")
	}
	switch filter.Scope {
	case ScopeMine:
		if actorUserID == "" {
			return nil, nil, invalid("scope", "mine needs an authenticated user")
		}
		conditions = append(conditions, "cases.assignee_user_id = ?")
		arguments = append(arguments, actorUserID)
	case ScopeUnassigned:
		conditions = append(conditions, "cases.assignee_user_id IS NULL")
	}
	if len(filter.AssigneeIDs) > 0 {
		conditions = append(conditions, "cases.assignee_user_id IN ?")
		arguments = append(arguments, filter.AssigneeIDs)
	}
	if len(filter.Severities) > 0 {
		conditions = append(conditions, "cases.severity IN ?")
		arguments = append(arguments, filter.Severities)
	}
	if len(filter.DetectionIDs) > 0 {
		conditions = append(conditions, "cases.detection_id IN ?")
		arguments = append(arguments, filter.DetectionIDs)
	}
	if len(filter.Outcomes) > 0 {
		conditions = append(conditions, "cases.outcome IN ?")
		arguments = append(arguments, filter.Outcomes)
	}
	if filter.Query != "" {
		if paging.AllDigits(filter.Query) {
			number, _ := strconv.ParseInt(filter.Query, 10, 64)
			conditions = append(conditions, "cases.case_number = ?")
			arguments = append(arguments, number)
		} else {
			pattern := strings.ToLower(paging.EscapeLike(filter.Query)) + "%"
			conditions = append(conditions, `lower(cases.title) LIKE ? ESCAPE '\'`)
			arguments = append(arguments, pattern)
		}
	}
	if filter.From != nil || filter.To != nil {
		column := timeFieldColumns[filter.TimeField]
		if filter.From != nil {
			conditions = append(conditions, column+" >= ?")
			arguments = append(arguments, filter.From.UTC())
		}
		if filter.To != nil {
			conditions = append(conditions, column+" < ?")
			arguments = append(arguments, filter.To.UTC())
		}
	}
	if condition, scopeArguments := scope.CaseCondition("cases.id", access.ActionCaseRead); condition != "" {
		conditions = append(conditions, condition)
		arguments = append(arguments, scopeArguments...)
	}
	return conditions, arguments, nil
}

// where joins conditions into a WHERE clause, or "" when empty.
func where(conditions []string) string {
	if len(conditions) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(conditions, " AND ")
}

// validTimelineCursorID accepts the opaque ids the timeline issues.
func validTimelineCursorID(id string) bool {
	return len(id) <= maxCursorIDBytes &&
		(strings.HasPrefix(id, "ev_") || strings.HasPrefix(id, "ac_"))
}

// listFilterHash is the hex SHA-256 of the canonical filter, so a cursor only
// continues the filters it was built for.
func listFilterHash(filter ListFilter, actorUserID string) string {
	input := filterHashInput{
		Statuses:       sortedValues(filter.Statuses),
		Scope:          filter.Scope,
		AssigneeIDs:    sortedValues(filter.AssigneeIDs),
		Severities:     sortedValues(filter.Severities),
		DetectionIDs:   sortedValues(filter.DetectionIDs),
		Outcomes:       sortedValues(filter.Outcomes),
		Query:          filter.Query,
		FromExpression: filter.FromExpression,
		ToExpression:   filter.ToExpression,
		TimeField:      filter.TimeField,
		Sort:           filter.Sort,
	}
	if filter.Scope == ScopeMine {
		input.ActorUserID = actorUserID
	}
	encoded, _ := json.Marshal(input)
	return paging.HashParts(string(encoded))
}

// sortedValues returns a sorted copy, so equivalent filters hash alike.
func sortedValues(values []string) []string {
	sorted := append([]string{}, values...)
	slices.Sort(sorted)
	return sorted
}

// utcTime returns a UTC copy of value, or nil.
func utcTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	utc := value.UTC()
	return &utc
}

// summary converts a row to the list item shape.
func (row summaryRow) summary() CaseSummary {
	summary := CaseSummary{
		ID:             row.ID,
		CaseNumber:     row.CaseNumber,
		Title:          row.Title,
		Status:         row.Status,
		Severity:       row.Severity,
		Outcome:        row.Outcome,
		ClosureReason:  row.ClosureReason,
		FirstEventAt:   row.FirstEventAt.UTC(),
		LastEventAt:    row.LastEventAt.UTC(),
		CreatedAt:      row.CreatedAt.UTC(),
		LastActivityAt: row.LastActivityAt.UTC(),
		ClosedAt:       utcTime(row.ClosedAt),
		Version:        row.Version,
	}
	if row.AssigneeUserID != nil && row.AssigneeDisplayName != nil {
		summary.Assignee = &CaseAssignee{ID: *row.AssigneeUserID, DisplayName: *row.AssigneeDisplayName}
	}
	return summary
}

// sortValue is the column value the active sort orders by.
func (row summaryRow) sortValue(sort string) time.Time {
	if sort == SortCreatedAtAsc {
		return row.CreatedAt.UTC()
	}
	return row.LastEventAt.UTC()
}

// selectCaseDetail reads one case with its assignee and closer.
const selectCaseDetail = `
	SELECT ` + caseSummaryColumns + `,
	       cases.previous_case_id::text AS previous_case_id,
	       cases.conclusion,
	       cases.closed_by::text AS closed_by_id,
	       closer.display_name AS closed_by_display_name
	FROM cases
	LEFT JOIN users AS assignee ON assignee.id = cases.assignee_user_id
	LEFT JOIN users AS closer ON closer.id = cases.closed_by`

// selectAlerts reads a case's alerts with their dispositions.
const selectAlerts = `
	SELECT alerts.id::text AS id,
	       alerts.summary AS title,
	       alerts.severity,
	       alerts.status,
	       alerts.detection_id,
	       alerts.detection_version,
	       alerts.evidence_count,
	       alerts.occurrence_count,
	       alerts.first_event_at,
	       alerts.last_event_at,
	       case_alerts.outcome,
	       case_alerts.closure_reason
	FROM case_alerts
	JOIN alerts ON alerts.id = case_alerts.alert_id
	WHERE case_alerts.case_id = ?`

// selectEvidenceTimeline reads the evidence rows of a case's alerts. The OCSF
// event lookup runs only for the final page, after the merged rows are limited.
const selectEvidenceTimeline = `
	SELECT 'ev_' || alert_evidence.alert_id::text || '_' || encode(alert_evidence.source_key_hash, 'hex') AS id,
	       'EVIDENCE' AS kind,
	       alert_evidence.event_time AS at,
	       alert_evidence.alert_id::text AS alert_id,
	       alert_evidence.document_id AS source_id,
	       alert_evidence.source_key_hash,
	       NULL::text AS actor_id,
	       NULL::text AS actor_display_name,
	       NULL::text AS action,
	       NULL::jsonb AS details
	FROM case_alerts
	JOIN alerts ON alerts.id = case_alerts.alert_id
	JOIN alert_evidence ON alert_evidence.alert_id = case_alerts.alert_id
	WHERE case_alerts.case_id = ?`

// selectActivityTimeline reads the allowlisted case audit rows and builds the
// contract's details from named keys only.
const selectActivityTimeline = `
	SELECT 'ac_' || audit_events.id::text AS id,
	       'ACTIVITY' AS kind,
	       audit_events.created_at AS at,
	       NULL::text AS alert_id,
	       NULL::text AS source_id,
	       NULL::bytea AS source_key_hash,
	       CASE WHEN audit_events.actor_type = 'SYSTEM' THEN NULL
	            ELSE audit_events.actor_id::text END AS actor_id,
	       CASE WHEN audit_events.actor_type = 'SYSTEM' THEN NULL
	            ELSE actor.display_name END AS actor_display_name,
	       CASE audit_events.event_name
	           WHEN 'simple_siem.case.created' THEN 'CASE_CREATED'
	           WHEN 'simple_siem.case.alert_added' THEN 'ALERT_ADDED'
	           WHEN 'simple_siem.case.assigned' THEN 'ASSIGNED'
	           WHEN 'simple_siem.case.unassigned' THEN 'UNASSIGNED'
	           WHEN 'simple_siem.case.status_changed' THEN 'STATUS_CHANGED'
	           WHEN 'simple_siem.case.closed' THEN 'CLOSED'
	           WHEN 'simple_siem.case.recurrence_linked' THEN 'RECURRENCE_LINKED'
	       END AS action,
	       CASE audit_events.event_name
	           WHEN 'simple_siem.case.created' THEN '{}'::jsonb
	           WHEN 'simple_siem.case.alert_added' THEN jsonb_build_object('alertId', audit_events.changes->>'alertId')
	           WHEN 'simple_siem.case.assigned' THEN jsonb_build_object('assignee',
	               jsonb_build_object('id', audit_events.changes->>'assigneeId',
	                                  'displayName', assignee.display_name))
	           WHEN 'simple_siem.case.unassigned' THEN '{}'::jsonb
	           WHEN 'simple_siem.case.status_changed' THEN jsonb_build_object(
	               'from', audit_events.changes->>'from',
	               'to', audit_events.changes->>'to')
	           WHEN 'simple_siem.case.closed' THEN jsonb_build_object(
	               'outcome', audit_events.changes->>'outcome',
	               'closureReason', audit_events.changes->>'closureReason')
	           WHEN 'simple_siem.case.recurrence_linked' THEN jsonb_build_object(
	               'caseId', previous.id::text,
	               'caseNumber', previous.case_number)
	       END AS details
	FROM audit_events
	LEFT JOIN users AS actor
	       ON audit_events.actor_type = 'USER'
	      AND actor.id = audit_events.actor_id::uuid
	LEFT JOIN users AS assignee
	       ON assignee.id = (audit_events.changes->>'assigneeId')::uuid
	LEFT JOIN cases AS previous
	       ON audit_events.event_name = 'simple_siem.case.recurrence_linked'
	      AND previous.id = (audit_events.changes->>'previousCaseId')::uuid
	WHERE audit_events.target_type = 'CASE'
	  AND audit_events.target_id = ?
	  AND audit_events.event_name IN ('simple_siem.case.created', 'simple_siem.case.alert_added',
	      'simple_siem.case.assigned', 'simple_siem.case.unassigned',
	      'simple_siem.case.status_changed', 'simple_siem.case.closed',
	      'simple_siem.case.recurrence_linked')`

// timelineSelect, timelinePage, and timelineTail put the keyset and limit
// before the OCSF event lookup, so only the paged evidence rows read the dataset
// cache. The inner UNION ALL shares one column set across both kinds.
const (
	timelineSelect = `SELECT entries.id, entries.kind, entries.at, entries.alert_id,
	       entries.source_id, cached.event AS ocsf, entries.actor_id,
	       entries.actor_display_name, entries.action, entries.details
	FROM (
	    SELECT * FROM (`
	timelinePage = `) AS merged`
	timelineTail = `) AS entries
	LEFT JOIN LATERAL (
	    SELECT dataset_events.event
	    FROM dataset_events
	    WHERE dataset_events.event_time = entries.at
	      AND dataset_events.source_key_hash = entries.source_key_hash
	    ORDER BY dataset_events.dataset
	    LIMIT 1
	) AS cached ON true
	ORDER BY entries.at, entries.id`
)

// Get returns one case by its id or its case number within the actor's scope.
func (service *Service) Get(ctx context.Context, actorUserID string, ref string) (CaseDetail, error) {
	database := service.database.WithContext(ctx)
	scope, err := access.LoadScope(ctx, service.database, actorUserID)
	if err != nil {
		return CaseDetail{}, err
	}
	if paging.AllDigits(ref) {
		number, err := strconv.ParseInt(ref, 10, 64)
		if err != nil {
			return CaseDetail{}, ErrCaseNotFound
		}
		return loadCaseDetail(database, scope, "cases.case_number = ?", number)
	}
	if !audit.ValidID(ref) {
		return CaseDetail{}, ErrCaseNotFound
	}
	return loadCaseDetail(database, scope, "cases.id = ?", ref)
}

// loadCaseDetail reads one detail inside database, applying the scope
// predicate in the detail, alert count, and linked-case reads.
func loadCaseDetail(database *gorm.DB, scope access.ActorScope, condition string, argument any) (CaseDetail, error) {
	whereClause := condition
	arguments := []any{argument}
	if caseCondition, caseArguments := scope.CaseCondition("cases.id", access.ActionCaseRead); caseCondition != "" {
		whereClause += " AND " + caseCondition
		arguments = append(arguments, caseArguments...)
	}
	var row detailRow
	if err := database.Raw(selectCaseDetail+" WHERE "+whereClause, arguments...).Scan(&row).Error; err != nil {
		return CaseDetail{}, fmt.Errorf("get case: %w", err)
	}
	if row.Summary.ID == "" {
		return CaseDetail{}, ErrCaseNotFound
	}

	detail := row.detail()
	alertCondition, alertArguments := scope.AlertCondition("alerts")
	countQuery := `SELECT count(*) FROM case_alerts
		JOIN alerts ON alerts.id = case_alerts.alert_id
		WHERE case_alerts.case_id = ?`
	countArguments := []any{row.Summary.ID}
	if alertCondition != "" {
		countQuery += " AND " + alertCondition
		countArguments = append(countArguments, alertArguments...)
	}
	if err := database.Raw(countQuery, countArguments...).Scan(&detail.AlertCount).Error; err != nil {
		return CaseDetail{}, fmt.Errorf("count case alerts: %w", err)
	}

	linked := make([]LinkedCase, 0, 3)
	linkedCondition, linkedArguments := scope.CaseCondition("cases.id", access.ActionCaseRead)
	if row.PreviousCaseID != nil {
		var previous LinkedCase
		query := `SELECT id::text AS id, case_number, title, status FROM cases WHERE id = ?`
		args := []any{*row.PreviousCaseID}
		if linkedCondition != "" {
			query += " AND " + linkedCondition
			args = append(args, linkedArguments...)
		}
		if err := database.Raw(query, args...).Scan(&previous).Error; err != nil {
			return CaseDetail{}, fmt.Errorf("read previous case: %w", err)
		}
		if previous.ID != "" {
			linked = append(linked, previous)
		}
	}
	var children []LinkedCase
	childQuery := `SELECT id::text AS id, case_number, title, status FROM cases WHERE previous_case_id = ?`
	childArguments := []any{row.Summary.ID}
	if linkedCondition != "" {
		childQuery += " AND " + linkedCondition
		childArguments = append(childArguments, linkedArguments...)
	}
	if err := database.Raw(childQuery+" ORDER BY case_number", childArguments...).Scan(&children).Error; err != nil {
		return CaseDetail{}, fmt.Errorf("read linked cases: %w", err)
	}
	linked = append(linked, children...)
	slices.SortFunc(linked, func(left, right LinkedCase) int {
		return cmp.Compare(left.CaseNumber, right.CaseNumber)
	})
	detail.LinkedCases = linked
	return detail, nil
}

// detail converts a row to the detail shape.
func (row detailRow) detail() CaseDetail {
	detail := CaseDetail{
		CaseSummary: row.Summary.summary(),
		Conclusion:  row.Conclusion,
	}
	if row.ClosedByID != nil && row.ClosedByDisplayName != nil {
		detail.ClosedBy = &CaseAssignee{ID: *row.ClosedByID, DisplayName: *row.ClosedByDisplayName}
	}
	return detail
}

// ListAlerts returns one page of a case's alerts, oldest first event first.
func (service *Service) ListAlerts(
	ctx context.Context, actorUserID string, caseID string, limit *int, cursor string,
) (AlertPage, error) {
	pageLimit, err := paging.NormalizeLimit(limit)
	if err != nil {
		return AlertPage{}, err
	}
	scope, err := access.LoadScope(ctx, service.database, actorUserID)
	if err != nil {
		return AlertPage{}, err
	}
	visible, err := caseVisibleForScope(ctx, service.database, scope, caseID, access.ActionCaseRead)
	if err != nil {
		return AlertPage{}, err
	}
	if !visible {
		return AlertPage{}, ErrCaseNotFound
	}
	if scope.Active() {
		alertReadable, err := caseVisibleForScope(ctx, service.database, scope, caseID, access.ActionAlertRead)
		if err != nil {
			return AlertPage{}, err
		}
		if !alertReadable {
			return AlertPage{}, ErrAccessDenied
		}
	}

	filterHash := paging.HashParts("case-alerts", caseID)
	var key *paging.CursorKey
	if cursor != "" {
		decoded, err := paging.ParseCursor(cursor, filterHash, audit.ValidID)
		if err != nil {
			return AlertPage{}, err
		}
		key = &decoded
	}

	conditions := make([]string, 0, 2)
	arguments := []any{caseID}
	if key != nil {
		conditions = append(conditions, "(alerts.first_event_at, alerts.id) > (?, ?)")
		arguments = append(arguments, key.SortValue, key.ID)
	}
	if alertCondition, alertArguments := scope.AlertCondition("alerts"); alertCondition != "" {
		conditions = append(conditions, alertCondition)
		arguments = append(arguments, alertArguments...)
	}
	arguments = append(arguments, pageLimit+1)

	var rows []alertSummaryRow
	query := selectAlerts
	if len(conditions) > 0 {
		query += " AND " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY alerts.first_event_at, alerts.id LIMIT ?"
	if err := service.database.WithContext(ctx).Raw(query, arguments...).Scan(&rows).Error; err != nil {
		return AlertPage{}, fmt.Errorf("list case alerts: %w", err)
	}

	rows, nextCursor := paging.TrimPage(rows, pageLimit, filterHash, func(row alertSummaryRow) (time.Time, string) {
		return row.FirstEventAt, row.ID
	})
	page := AlertPage{Items: make([]AlertSummary, 0, len(rows)), NextCursor: nextCursor, Limit: pageLimit}
	for _, row := range rows {
		page.Items = append(page.Items, row.summary())
	}
	return page, nil
}

// summary converts a row to the alert shape.
func (row alertSummaryRow) summary() AlertSummary {
	return AlertSummary{
		ID:               row.ID,
		Title:            row.Title,
		Severity:         row.Severity,
		Status:           row.Status,
		DetectionID:      row.DetectionID,
		DetectionVersion: row.DetectionVersion,
		EvidenceCount:    row.EvidenceCount,
		OccurrenceCount:  row.OccurrenceCount,
		FirstEventAt:     row.FirstEventAt.UTC(),
		LastEventAt:      row.LastEventAt.UTC(),
		Outcome:          row.Outcome,
		ClosureReason:    row.ClosureReason,
	}
}

// Timeline returns one page of a case's evidence and activity entries.
func (service *Service) Timeline(
	ctx context.Context, actorUserID string, caseID string, kind string, limit *int, cursor string,
) (TimelinePage, error) {
	switch kind {
	case "", KindEvidence, KindActivity:
	default:
		return TimelinePage{}, invalid("kind", "kind %q is not EVIDENCE or ACTIVITY", kind)
	}
	pageLimit, err := paging.NormalizeLimit(limit)
	if err != nil {
		return TimelinePage{}, err
	}
	scope, err := access.LoadScope(ctx, service.database, actorUserID)
	if err != nil {
		return TimelinePage{}, err
	}
	visible, err := caseVisibleForScope(ctx, service.database, scope, caseID, access.ActionCaseRead)
	if err != nil {
		return TimelinePage{}, err
	}
	if !visible {
		return TimelinePage{}, ErrCaseNotFound
	}
	canReadAlerts := true
	if scope.Active() {
		canReadAlerts, err = caseVisibleForScope(ctx, service.database, scope, caseID, access.ActionAlertRead)
		if err != nil {
			return TimelinePage{}, err
		}
		if !canReadAlerts && (kind == "" || kind == KindEvidence) {
			return TimelinePage{}, ErrAccessDenied
		}
	}

	filterHash := paging.HashParts("case-timeline", caseID, kind)
	var key *paging.CursorKey
	if cursor != "" {
		decoded, err := paging.ParseCursor(cursor, filterHash, validTimelineCursorID)
		if err != nil {
			return TimelinePage{}, err
		}
		key = &decoded
	}

	branches := make([]string, 0, 2)
	arguments := make([]any, 0, 8)
	if kind == "" || kind == KindEvidence {
		branch := selectEvidenceTimeline
		arguments = append(arguments, caseID)
		if alertCondition, alertArguments := scope.AlertCondition("alerts"); alertCondition != "" {
			branch += " AND " + alertCondition
			arguments = append(arguments, alertArguments...)
		}
		branches = append(branches, branch)
	}
	if kind == "" || kind == KindActivity {
		branch, branchArguments := activityTimelineBranch(scope, caseID, canReadAlerts)
		branches = append(branches, branch)
		arguments = append(arguments, branchArguments...)
	}
	query := timelineSelect + strings.Join(branches, " UNION ALL ") + timelinePage
	if key != nil {
		query += " WHERE (merged.at, merged.id) > (?, ?)"
		arguments = append(arguments, key.SortValue, key.ID)
	}
	query += " ORDER BY merged.at, merged.id LIMIT ?" + timelineTail
	arguments = append(arguments, pageLimit+1)

	var rows []timelineRow
	if err := service.database.WithContext(ctx).Raw(query, arguments...).Scan(&rows).Error; err != nil {
		return TimelinePage{}, fmt.Errorf("read case timeline: %w", err)
	}

	rows, nextCursor := paging.TrimPage(rows, pageLimit, filterHash, func(row timelineRow) (time.Time, string) {
		return row.At, row.ID
	})
	page := TimelinePage{Items: make([]TimelineEntry, 0, len(rows)), NextCursor: nextCursor, Limit: pageLimit}
	for _, row := range rows {
		entry, err := row.entry()
		if err != nil {
			return TimelinePage{}, err
		}
		page.Items = append(page.Items, entry)
	}
	return page, nil
}

// entry converts a row to the timeline entry of its kind.
func (row timelineRow) entry() (TimelineEntry, error) {
	entry := TimelineEntry{ID: row.ID, Kind: row.Kind, At: row.At.UTC()}
	switch row.Kind {
	case KindEvidence:
		if row.AlertID != nil {
			entry.AlertID = *row.AlertID
		}
		if row.SourceID != nil {
			entry.SourceID = *row.SourceID
		}
		entry.OCSF = json.RawMessage("null")
		if len(row.OCSF) > 0 {
			redacted, err := alerts.RedactOCSFJSON(row.OCSF)
			if err != nil {
				return TimelineEntry{}, fmt.Errorf("redact timeline ocsf: %w", err)
			}
			entry.OCSF = redacted
		}
	case KindActivity:
		if row.ActorID != nil && row.ActorDisplayName != nil {
			actor, err := json.Marshal(CaseAssignee{ID: *row.ActorID, DisplayName: *row.ActorDisplayName})
			if err != nil {
				return TimelineEntry{}, fmt.Errorf("encode timeline actor: %w", err)
			}
			entry.Actor = actor
		} else {
			entry.Actor = json.RawMessage("null")
		}
		if row.Action != nil {
			entry.Action = *row.Action
		}
		details := map[string]any{}
		if len(row.Details) > 0 {
			if err := json.Unmarshal(row.Details, &details); err != nil {
				return TimelineEntry{}, fmt.Errorf("decode timeline details: %w", err)
			}
		}
		encoded, err := json.Marshal(details)
		if err != nil {
			return TimelineEntry{}, fmt.Errorf("encode timeline details: %w", err)
		}
		entry.Details = encoded
	}
	return entry, nil
}

// caseVisibleForScope reports whether caseID exists and satisfies action
// under scope. In PREVIEW every existing case is visible.
func caseVisibleForScope(
	ctx context.Context, database *gorm.DB, scope access.ActorScope, caseID string, action access.Action,
) (bool, error) {
	if !audit.ValidID(caseID) {
		return false, nil
	}
	query := "SELECT EXISTS (SELECT 1 FROM cases WHERE id = ?"
	arguments := []any{caseID}
	if condition, scopeArguments := scope.CaseCondition("cases.id", action); condition != "" {
		query += " AND " + condition
		arguments = append(arguments, scopeArguments...)
	}
	query += ")"
	var visible bool
	if err := database.WithContext(ctx).Raw(query, arguments...).Scan(&visible).Error; err != nil {
		return false, fmt.Errorf("check case visibility: %w", err)
	}
	return visible, nil
}

func activityTimelineBranch(
	scope access.ActorScope, caseID string, canReadAlerts bool,
) (string, []any) {
	branch := selectActivityTimeline
	arguments := []any{caseID}
	if !scope.Active() {
		return branch, arguments
	}
	if caseCondition, caseArguments := scope.CaseCondition("cases.id", access.ActionCaseRead); caseCondition != "" {
		branch += ` AND EXISTS (
			SELECT 1 FROM cases
			WHERE cases.id::text = audit_events.target_id AND ` + caseCondition + `)`
		arguments = append(arguments, caseArguments...)
	}
	if previousCondition, previousArguments := scope.CaseCondition("previous.id", access.ActionCaseRead); previousCondition != "" {
		branch += ` AND (audit_events.event_name <> 'simple_siem.case.recurrence_linked' OR ` + previousCondition + `)`
		arguments = append(arguments, previousArguments...)
	}
	if !canReadAlerts {
		branch += " AND audit_events.event_name <> 'simple_siem.case.alert_added'"
	}
	return branch, arguments
}

// Assign sets or clears a case's assignee and returns the fresh detail.
func (service *Service) Assign(ctx context.Context, actor Actor, caseID string, assigneeID *string, version int) (CaseDetail, error) {
	caseID = strings.ToLower(caseID)
	if assigneeID != nil {
		normalized := strings.ToLower(*assigneeID)
		assigneeID = &normalized
	}
	if !audit.ValidID(caseID) {
		return CaseDetail{}, ErrCaseNotFound
	}
	if assigneeID != nil && !audit.ValidID(*assigneeID) {
		return CaseDetail{}, ErrInvalidAssignee
	}

	var detail CaseDetail
	err := service.database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		state, err := access.LockPolicy(tx)
		if err != nil {
			return err
		}
		scope := access.ActorScope{}
		if state == access.PolicyStateActive {
			scope, err = access.LoadScope(ctx, tx, actor.UserID)
			if err != nil {
				return err
			}
			if _, err := lockCaseAlerts(tx, caseID); err != nil {
				return err
			}
		}

		var current caseRow
		err = tx.Raw(`
			SELECT id::text AS id, case_number, status,
			       assignee_user_id::text AS assignee_user_id, version
			FROM cases
			WHERE id = ?
			FOR UPDATE`, caseID).Scan(&current).Error
		if err != nil {
			return fmt.Errorf("lock case: %w", err)
		}
		if current.ID == "" {
			return ErrCaseNotFound
		}
		if scope.Active() {
			if err := requireCaseAction(ctx, tx, scope, caseID, access.ActionCaseWrite); err != nil {
				return err
			}
		}
		if current.Status == StatusClosed {
			return ErrCaseClosed
		}
		if current.Version != version {
			return ErrVersionConflict
		}

		assigneeChanged := (current.AssigneeUserID == nil) != (assigneeID == nil) ||
			(current.AssigneeUserID != nil && *current.AssigneeUserID != *assigneeID)
		statusMoved := assigneeID != nil && transitionAllowed(current.Status, StatusInProgress, TriggerAssign)
		if scope.Active() && assigneeID != nil {
			if err := lockValidAssignee(tx, *assigneeID); err != nil {
				return err
			}
			if err := requireAssigneeVisibility(ctx, tx, *assigneeID, caseID); err != nil {
				return err
			}
		}
		if !assigneeChanged && !statusMoved {
			detail, err = loadCaseDetail(tx, scope, "cases.id = ?", caseID)
			return err
		}

		if !scope.Active() && assigneeID != nil {
			if err := lockValidAssignee(tx, *assigneeID); err != nil {
				return err
			}
		}

		update := "UPDATE cases SET assignee_user_id = ?, last_activity_at = greatest(cases.last_activity_at, clock_timestamp()), updated_at = now(), version = version + 1"
		if statusMoved {
			update += ", status = 'IN_PROGRESS'"
		}
		if err := tx.Exec(update+" WHERE id = ?", assigneeID, caseID).Error; err != nil {
			return fmt.Errorf("assign case: %w", err)
		}

		link := service.caseLink(current.CaseNumber)
		if assigneeChanged {
			eventName, action := eventCaseUnassigned, "unassign"
			changes := map[string]any{}
			if assigneeID != nil {
				eventName, action = eventCaseAssigned, "assign"
				changes = map[string]any{"assigneeId": *assigneeID}
			}
			if err := audit.Record(tx, userCaseAuditEvent(actor, caseID, eventName, action, changes)); err != nil {
				return err
			}

			var assignedID any
			if assigneeID != nil {
				assignedID = *assigneeID
			}
			if err := outbox.Record(tx, userCaseEvent(outbox.TypeCaseAssigned, caseID, actor.UserID, map[string]any{
				"caseId":     caseID,
				"caseNumber": current.CaseNumber,
				"assigneeId": assignedID,
				"onCall":     false,
				"link":       link,
			})); err != nil {
				return err
			}
		}
		if statusMoved {
			if err := audit.Record(tx, userCaseAuditEvent(actor, caseID, eventCaseStatusChanged, "change_status",
				map[string]any{"from": StatusOpen, "to": StatusInProgress})); err != nil {
				return err
			}
			if err := outbox.Record(tx, userCaseEvent(outbox.TypeCaseStatusChanged, caseID, actor.UserID, map[string]any{
				"caseId":     caseID,
				"caseNumber": current.CaseNumber,
				"from":       StatusOpen,
				"to":         StatusInProgress,
				"link":       link,
			})); err != nil {
				return err
			}
		}

		detail, err = loadCaseDetail(tx, scope, "cases.id = ?", caseID)
		return err
	})
	if err != nil {
		return CaseDetail{}, err
	}
	return detail, nil
}

// lockCaseAlerts locks the alerts currently linked to a case in id order and
// returns their ids. A close must use these ids so it never locks an alert
// after locking the case row, which would invert the alert-then-case order.
func lockCaseAlerts(tx *gorm.DB, caseID string) ([]string, error) {
	var alertIDs []string
	err := tx.Raw(`
		SELECT alerts.id::text AS id
		FROM case_alerts
		JOIN alerts ON alerts.id = case_alerts.alert_id
		WHERE case_alerts.case_id = ?
		ORDER BY alerts.id
		FOR UPDATE OF alerts`, caseID).Scan(&alertIDs).Error
	if err != nil {
		return nil, fmt.Errorf("lock case alerts: %w", err)
	}
	return alertIDs, nil
}

func requireCaseAction(
	ctx context.Context, database *gorm.DB, scope access.ActorScope, caseID string, action access.Action,
) error {
	canRead, err := caseVisibleForScope(ctx, database, scope, caseID, access.ActionCaseRead)
	if err != nil {
		return err
	}
	if !canRead {
		return ErrCaseNotFound
	}
	canAct, err := caseVisibleForScope(ctx, database, scope, caseID, action)
	if err != nil {
		return err
	}
	if !canAct {
		return ErrAccessDenied
	}
	return nil
}

func requireAssigneeVisibility(ctx context.Context, database *gorm.DB, assigneeID, caseID string) error {
	scope, err := access.LoadScope(ctx, database, assigneeID)
	if err != nil {
		return err
	}
	visible, err := caseVisibleForScope(ctx, database, scope, caseID, access.ActionCaseRead)
	if err != nil {
		return err
	}
	if !visible {
		return ErrInvalidAssignee
	}
	return nil
}

// Counts returns the capped status and scope counts of the case queue. status
// selects the tab whose scope counts follow, or "" for every status.
func (service *Service) Counts(ctx context.Context, actorUserID string, filter ListFilter, status string) (Counts, error) {
	filter = normalizeFilter(filter)
	if err := ValidateListFilter(filter); err != nil {
		return Counts{}, err
	}
	filter.Query = strings.TrimSpace(filter.Query)
	tabStatus, err := countsStatus(status)
	if err != nil {
		return Counts{}, err
	}
	scope, err := access.LoadScope(ctx, service.database, actorUserID)
	if err != nil {
		return Counts{}, err
	}

	base := countsBase(filter)
	rangeFree := base
	rangeFree.From, rangeFree.To = nil, nil
	counts := Counts{Cap: CountsCap}
	statusQueries := []countQuery{
		{&counts.Status.Open, withStatus(rangeFree, StatusOpen)},
		{&counts.Status.InProgress, withStatus(rangeFree, StatusInProgress)},
		{&counts.Status.Closed, withStatus(base, StatusClosed)},
		{&counts.Status.All, withStatus(base, "")},
	}
	for _, query := range statusQueries {
		if err := service.countInto(ctx, actorUserID, query, scope); err != nil {
			return Counts{}, err
		}
	}

	scopeBase := withStatus(base, tabStatus)
	if tabStatus != StatusClosed && tabStatus != "" {
		scopeBase.From, scopeBase.To = nil, nil
	}
	scopeMine := scopeBase
	scopeMine.Scope = ScopeMine
	scopeUnassigned := scopeBase
	scopeUnassigned.Scope = ScopeUnassigned
	scopeQueries := []countQuery{
		{&counts.Scope.Mine, scopeMine},
		{&counts.Scope.Unassigned, scopeUnassigned},
	}
	for _, query := range scopeQueries {
		if err := service.countInto(ctx, actorUserID, query, scope); err != nil {
			return Counts{}, err
		}
	}
	counts.Scope.All = tabStatusCount(counts.Status, tabStatus)

	return counts, nil
}

// countInto runs one capped count into its target.
func (service *Service) countInto(
	ctx context.Context, actorUserID string, query countQuery, scope access.ActorScope,
) error {
	count, err := service.countCases(ctx, actorUserID, query.filter, scope)
	if err != nil {
		return err
	}
	*query.target = count
	return nil
}

// tabStatusCount is the scope-all value already computed for the tab.
func tabStatusCount(status StatusCounts, tabStatus string) int64 {
	switch tabStatus {
	case StatusOpen:
		return status.Open
	case StatusInProgress:
		return status.InProgress
	case StatusClosed:
		return status.Closed
	default:
		return status.All
	}
}

// countCases counts the filtered cases without scanning past the cap.
func (service *Service) countCases(
	ctx context.Context, actorUserID string, filter ListFilter, scope access.ActorScope,
) (int64, error) {
	conditions, arguments, err := caseConditionsForScope(filter, actorUserID, scope)
	if err != nil {
		return 0, err
	}
	arguments = append(arguments, CountsCap)
	var count int64
	query := "SELECT count(*) FROM (SELECT 1 FROM cases" + where(conditions) + " LIMIT ?) AS capped"
	if err := service.database.WithContext(ctx).Raw(query, arguments...).Scan(&count).Error; err != nil {
		return 0, fmt.Errorf("count cases: %w", err)
	}
	return count, nil
}

// countsBase clears the list fields the counts ignore.
func countsBase(filter ListFilter) ListFilter {
	filter.Statuses = nil
	filter.Scope = ScopeAll
	filter.Cursor = ""
	filter.Limit = nil
	filter.Sort = ""
	return filter
}

// withStatus returns a copy of filter for one status, or for all when status is
// empty.
func withStatus(filter ListFilter, status string) ListFilter {
	if status == "" {
		filter.Statuses = nil
	} else {
		filter.Statuses = []string{status}
	}
	return filter
}

// countsStatus checks the counts tab: a case status, or "" for every status.
func countsStatus(status string) (string, error) {
	switch status {
	case "", StatusOpen, StatusInProgress, StatusClosed:
		return status, nil
	default:
		return "", invalid("status", "status %q is not OPEN, IN_PROGRESS, or CLOSED", status)
	}
}

var histogramIntervals = []histogramInterval{
	{"1m", time.Minute, "1 minute"},
	{"5m", 5 * time.Minute, "5 minutes"},
	{"15m", 15 * time.Minute, "15 minutes"},
	{"30m", 30 * time.Minute, "30 minutes"},
	{"1h", time.Hour, "1 hour"},
	{"3h", 3 * time.Hour, "3 hours"},
	{"6h", 6 * time.Hour, "6 hours"},
	{"12h", 12 * time.Hour, "12 hours"},
	{"1d", 24 * time.Hour, "1 day"},
}

// Histogram returns the severity counts per bucket over a required range.
func (service *Service) Histogram(ctx context.Context, actorUserID string, filter ListFilter) (Histogram, error) {
	filter = normalizeFilter(filter)
	if err := ValidateListFilter(filter); err != nil {
		return Histogram{}, err
	}
	filter.Query = strings.TrimSpace(filter.Query)
	if filter.From == nil {
		return Histogram{}, invalid("from", "from is required")
	}
	if filter.To == nil {
		return Histogram{}, invalid("to", "to is required")
	}
	span := filter.To.Sub(*filter.From)
	if span > maxHistogramRangeDays*24*time.Hour {
		return Histogram{}, invalid("from", "the range must be at most %d days", maxHistogramRangeDays)
	}

	interval := chooseHistogramInterval(span)
	alignedFrom := filter.From.Truncate(interval.duration).UTC()
	scope, err := access.LoadScope(ctx, service.database, actorUserID)
	if err != nil {
		return Histogram{}, err
	}
	conditions, arguments, err := caseConditionsForScope(filter, actorUserID, scope)
	if err != nil {
		return Histogram{}, err
	}
	column := timeFieldColumns[filter.TimeField]
	query := "SELECT date_bin(?::interval, " + column + ", ?) AS bucket_start, " +
		"cases.severity, count(*) AS count FROM cases" + where(conditions) +
		" GROUP BY bucket_start, cases.severity"
	queryArguments := append([]any{interval.value, alignedFrom}, arguments...)

	var rows []histogramCountRow
	if err := service.database.WithContext(ctx).Raw(query, queryArguments...).Scan(&rows).Error; err != nil {
		return Histogram{}, fmt.Errorf("read case histogram: %w", err)
	}

	countsByStart := make(map[int64]SeverityCounts, len(rows))
	for _, row := range rows {
		start := row.BucketStart.UTC().UnixNano()
		counts := countsByStart[start]
		switch row.Severity {
		case string(alerts.SeverityHigh):
			counts.High += row.Count
		case string(alerts.SeverityMedium):
			counts.Medium += row.Count
		case string(alerts.SeverityLow):
			counts.Low += row.Count
		}
		countsByStart[start] = counts
	}

	buckets := make([]HistogramBucket, 0, int(span/interval.duration)+1)
	for start := alignedFrom; start.Before(*filter.To); start = start.Add(interval.duration) {
		buckets = append(buckets, HistogramBucket{
			Start:  start,
			Counts: countsByStart[start.UnixNano()],
		})
	}
	return Histogram{Interval: interval.label, Buckets: buckets}, nil
}

// chooseHistogramInterval picks the smallest interval that gives at most
// maxHistogramBuckets buckets, falling back to a day.
func chooseHistogramInterval(span time.Duration) histogramInterval {
	for _, interval := range histogramIntervals {
		if span <= maxHistogramBuckets*interval.duration {
			return interval
		}
	}
	return histogramIntervals[len(histogramIntervals)-1]
}

// lockValidAssignee locks the user and checks the assign contract: the user
// must exist, be ACTIVE, and hold case:read through a role.
func lockValidAssignee(database *gorm.DB, userID string) error {
	var row struct {
		ID      string `gorm:"column:id"`
		Status  string `gorm:"column:status"`
		CanRead bool   `gorm:"column:can_read"`
	}
	err := database.Raw(`
		SELECT users.id::text AS id, users.status,
		       EXISTS (
		           SELECT 1
		           FROM user_roles
		           JOIN role_permissions ON role_permissions.role_name = user_roles.role_name
		           WHERE user_roles.user_id = users.id
		             AND role_permissions.permission = 'case:read'
		       ) AS can_read
		FROM users
		WHERE users.id = ?
		FOR SHARE`, userID).Scan(&row).Error
	if err != nil {
		return fmt.Errorf("lock assignee: %w", err)
	}
	if row.ID == "" || row.Status != userStatusActive || !row.CanRead {
		return ErrInvalidAssignee
	}
	return nil
}

// userCaseAuditEvent fills the fields of an analyst-driven case audit event.
func userCaseAuditEvent(actor Actor, caseID, name, action string, changes map[string]any) audit.Event {
	actorID := actor.UserID
	sessionID := actor.SessionID
	return audit.Event{
		EventName:      name,
		EventCategory:  "CASE",
		EventOutcome:   "SUCCESS",
		ActorType:      "USER",
		ActorID:        &actorID,
		ActorSessionID: &sessionID,
		RequestID:      actor.RequestID,
		SourceIP:       actor.IP,
		TargetType:     "CASE",
		TargetID:       caseID,
		Action:         action,
		Changes:        changes,
	}
}

// userCaseEvent builds an outbox event caused by an analyst.
func userCaseEvent(eventType, caseID, userID string, payload map[string]any) outbox.Event {
	return outbox.Event{
		Type:      eventType,
		Version:   1,
		Actor:     outbox.Actor{Type: outbox.ActorUser, ID: userID},
		SubjectID: caseID,
		Payload:   payload,
	}
}

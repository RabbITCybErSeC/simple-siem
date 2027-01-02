package alerts

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"github.com/RabbITCybErSeC/simple-siem/internal/paging"
	"gorm.io/gorm"
)

// alertTimeFieldColumns maps the contract's time field names to columns. Only
// a value found here may reach a query.
var alertTimeFieldColumns = map[string]string{
	timeFieldLastEventAt:  "alerts.last_event_at",
	timeFieldFirstEventAt: "alerts.first_event_at",
	timeFieldCreatedAt:    "alerts.created_at",
}

// alertSorts are the only ORDER BY fragments and keysets the list uses.
var alertSorts = map[string]struct {
	order  string
	keyset string
}{
	sortLastEventAtDesc: {
		order:  "alerts.last_event_at DESC, alerts.id DESC",
		keyset: "(alerts.last_event_at, alerts.id) < (?, ?)",
	},
	sortCreatedAtAsc: {
		order:  "alerts.created_at, alerts.id",
		keyset: "(alerts.created_at, alerts.id) > (?, ?)",
	},
}

// alertSummaryColumns are the columns of one list item.
const alertSummaryColumns = `
	alerts.id::text AS id,
	alerts.summary AS title,
	alerts.severity,
	alerts.status,
	alerts.detection_id,
	alerts.detection_version,
	alerts.evidence_count,
	alerts.occurrence_count,
	alerts.first_event_at,
	alerts.last_event_at,
	alerts.created_at,
	case_alerts.outcome,
	case_alerts.closure_reason,
	cases.id::text AS case_id,
	cases.case_number`

// selectAlertSummaries reads alerts with their cases and dispositions.
const selectAlertSummaries = `
	SELECT ` + alertSummaryColumns + `
	FROM alerts
	LEFT JOIN case_alerts ON case_alerts.alert_id = alerts.id
	LEFT JOIN cases ON cases.id = case_alerts.case_id`

// selectAlertDetail reads one alert with its summary join, the newest
// occurrence's run, and its linked alert ids in one query.
func selectAlertDetailSQL(scope access.ActorScope) (string, []any) {
	linkedFilter := ""
	var arguments []any
	if linkedCondition, linkedArguments := scope.AlertCondition("linked"); linkedCondition != "" {
		linkedFilter = " AND " + linkedCondition
		arguments = append(arguments, linkedArguments...)
	}
	query := `
	SELECT ` + alertSummaryColumns + `,
	       alerts.identity_hash AS alert_identity_hash,
	       alerts.identity_schema_version,
	       alerts.identity,
	       alerts.coalescing,
	       alerts.subject,
	       alerts.details,
	       (SELECT detection_run_id::text
	        FROM alert_occurrences
	        WHERE alert_id = alerts.id
	        ORDER BY observed_at DESC, id DESC
	        LIMIT 1) AS last_detection_run_id,
	       array_to_json(ARRAY(
	           SELECT linked.id::text
	           FROM alerts AS linked
	           WHERE (linked.id = alerts.previous_alert_id
	              OR linked.previous_alert_id = alerts.id)` + linkedFilter + `
	           ORDER BY linked.first_event_at, linked.id
	       )) AS linked_alert_ids,
	       alerts.updated_at
	FROM alerts
	LEFT JOIN case_alerts ON case_alerts.alert_id = alerts.id
	LEFT JOIN cases ON cases.id = case_alerts.case_id`
	return query, arguments
}

// Redact returns a copy of event with sensitive unmapped values and session
// identifiers replaced by the any-depth audit rule.
func Redact(event ocsf.Event) ocsf.Event {
	redacted := event.Clone()
	if base, ok := redacted.AsBaseEvent(); ok {
		base.Unmapped = redactOCSFMap(base.Unmapped)
		if base.Actor.Session.UID != "" {
			base.Actor.Session.UID = redactedValue
		}
		return redacted
	}
	if auth, ok := redacted.AsAuthentication(); ok {
		auth.Unmapped = redactOCSFMap(auth.Unmapped)
		if auth.Actor.Session.UID != "" {
			auth.Actor.Session.UID = redactedValue
		}
		if auth.Session.UID != "" {
			auth.Session.UID = redactedValue
		}
	}
	return redacted
}

// RedactIdentity returns a copy of an alert's identity with every value whose
// path's final segment names a secret replaced. A nil map stays nil.
func RedactIdentity(identity map[string]*string) map[string]*string {
	if identity == nil {
		return nil
	}
	redacted := make(map[string]*string, len(identity))
	for path, value := range identity {
		if value == nil {
			redacted[path] = nil
			continue
		}
		if audit.IsSensitiveKey(identityLeaf(path)) {
			secret := redactedValue
			redacted[path] = &secret
			continue
		}
		copied := *value
		redacted[path] = &copied
	}
	return redacted
}

// RedactOCSFJSON redacts raw JSONB OCSF with the same rule as alert events. A
// value that is not a JSON object becomes null, matching the timeline contract.
func RedactOCSFJSON(raw []byte) (json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var values map[string]any
	if err := decoder.Decode(&values); err != nil {
		return json.RawMessage("null"), nil
	}
	redacted, _, err := audit.RedactValues(values)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func redactOCSFMap(values map[string]any) map[string]any {
	if values == nil {
		return nil
	}
	redacted, _, err := audit.RedactValues(values)
	if err != nil {
		return values
	}
	return redacted
}

// RedactDetails returns a redacted copy of an alert's details. A nil map stays
// nil.
func RedactDetails(details map[string]string) map[string]string {
	return redactMap(details)
}

// identityLeaf is the last dot-separated segment of an identity path.
func identityLeaf(path string) string {
	if index := strings.LastIndexByte(path, '.'); index >= 0 {
		return path[index+1:]
	}
	return path
}

// redactMap copies values, replacing every key the audit rule treats as a
// secret.
func redactMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	redacted := make(map[string]string, len(values))
	for key, value := range values {
		if audit.IsSensitiveKey(key) {
			redacted[key] = redactedValue
		} else {
			redacted[key] = value
		}
	}
	return redacted
}

// List returns one cursor page of alerts.
func (reader *Reader) List(ctx context.Context, actorUserID string, filter ListFilter) (Page[AlertSummary], error) {
	query, err := paging.NormalizeQuery(filter.Query)
	if err != nil {
		return Page[AlertSummary]{}, err
	}
	filter.Query = query
	if filter.TimeField == "" {
		filter.TimeField = timeFieldLastEventAt
	}
	if filter.Sort == "" {
		filter.Sort = sortLastEventAtDesc
	}
	if err := validateListFilter(filter); err != nil {
		return Page[AlertSummary]{}, err
	}
	limit, err := paging.NormalizeLimit(filter.Limit)
	if err != nil {
		return Page[AlertSummary]{}, err
	}
	scope, err := access.LoadScope(ctx, reader.Database, actorUserID)
	if err != nil {
		return Page[AlertSummary]{}, err
	}

	filterHash := listFilterHash(filter)
	var key *paging.CursorKey
	if filter.Cursor != "" {
		decoded, err := paging.ParseCursor(filter.Cursor, filterHash, audit.ValidID)
		if err != nil {
			return Page[AlertSummary]{}, err
		}
		key = &decoded
	}

	conditions, arguments := alertConditions(filter, key, scope)
	statement := selectAlertSummaries
	if len(conditions) > 0 {
		statement += " WHERE " + strings.Join(conditions, " AND ")
	}
	statement += " ORDER BY " + alertSorts[filter.Sort].order + " LIMIT ?"
	arguments = append(arguments, limit+1)

	var rows []alertSummaryRow
	if err := reader.Database.WithContext(ctx).Raw(statement, arguments...).Scan(&rows).Error; err != nil {
		return Page[AlertSummary]{}, fmt.Errorf("list alerts: %w", err)
	}

	rows, nextCursor := paging.TrimPage(rows, limit, filterHash, func(row alertSummaryRow) (time.Time, string) {
		return row.sortValue(filter.Sort), row.ID
	})
	page := Page[AlertSummary]{Items: make([]AlertSummary, 0, len(rows)), NextCursor: nextCursor, Limit: limit}
	for _, row := range rows {
		page.Items = append(page.Items, row.summary())
	}
	return page, nil
}

// validateListFilter rejects filter values outside the list contract's bounds.
func validateListFilter(filter ListFilter) error {
	lists := []struct {
		parameter string
		values    []string
	}{
		{"status", filter.Statuses},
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
		switch status {
		case "OPEN", "SUPPRESSED", "CLOSED":
		default:
			return invalid("status", "status %q is not OPEN, SUPPRESSED, or CLOSED", status)
		}
	}
	for _, severity := range filter.Severities {
		switch Severity(severity) {
		case SeverityLow, SeverityMedium, SeverityHigh:
		default:
			return invalid("severity", "severity %q is not LOW, MEDIUM, or HIGH", severity)
		}
	}
	for _, detectionID := range filter.DetectionIDs {
		if !config.ValidDetectionID(detectionID) {
			return invalid("detection", "detection %q is not a detection id", detectionID)
		}
	}
	for _, outcome := range filter.Outcomes {
		switch outcome {
		case "MALICIOUS", "ACCEPTED":
		default:
			return invalid("outcome", "outcome %q is not MALICIOUS or ACCEPTED", outcome)
		}
	}
	if paging.AllDigits(filter.Query) {
		if _, err := strconv.ParseInt(filter.Query, 10, 64); err != nil {
			return invalid("q", "the case number is too large")
		}
	}
	switch filter.TimeField {
	case timeFieldLastEventAt, timeFieldFirstEventAt, timeFieldCreatedAt:
	default:
		return invalid("timeField", "timeField %q is not supported", filter.TimeField)
	}
	switch filter.Sort {
	case sortLastEventAtDesc, sortCreatedAtAsc:
	default:
		return invalid("sort", "sort %q is not supported", filter.Sort)
	}
	if filter.From != nil && filter.To != nil && !filter.From.Before(*filter.To) {
		return invalid("from", "from must be before to")
	}
	return nil
}

// alertConditions builds the WHERE conditions of one list page. All values are
// bound parameters; only allowlisted columns reach the SQL.
func alertConditions(
	filter ListFilter, key *paging.CursorKey, scope access.ActorScope,
) ([]string, []any) {
	conditions := make([]string, 0, 9)
	arguments := make([]any, 0, 11)
	if len(filter.Statuses) > 0 {
		conditions = append(conditions, "alerts.status IN ?")
		arguments = append(arguments, filter.Statuses)
	}
	if len(filter.Severities) > 0 {
		conditions = append(conditions, "alerts.severity IN ?")
		arguments = append(arguments, filter.Severities)
	}
	if len(filter.DetectionIDs) > 0 {
		conditions = append(conditions, "alerts.detection_id IN ?")
		arguments = append(arguments, filter.DetectionIDs)
	}
	if len(filter.Outcomes) > 0 {
		conditions = append(conditions, "case_alerts.outcome IN ?")
		arguments = append(arguments, filter.Outcomes)
	}
	if filter.Query != "" {
		if paging.AllDigits(filter.Query) {
			number, _ := strconv.ParseInt(filter.Query, 10, 64)
			conditions = append(conditions, "cases.case_number = ?")
			arguments = append(arguments, number)
		} else {
			pattern := strings.ToLower(paging.EscapeLike(filter.Query)) + "%"
			conditions = append(conditions, `lower(alerts.summary) LIKE ? ESCAPE '\'`)
			arguments = append(arguments, pattern)
		}
	}
	if filter.From != nil || filter.To != nil {
		column := alertTimeFieldColumns[filter.TimeField]
		if filter.From != nil {
			conditions = append(conditions, column+" >= ?")
			arguments = append(arguments, filter.From.UTC())
		}
		if filter.To != nil {
			conditions = append(conditions, column+" < ?")
			arguments = append(arguments, filter.To.UTC())
		}
	}
	if key != nil {
		conditions = append(conditions, alertSorts[filter.Sort].keyset)
		arguments = append(arguments, key.SortValue, key.ID)
	}
	if condition, scopeArguments := scope.AlertCondition("alerts"); condition != "" {
		conditions = append(conditions, condition)
		arguments = append(arguments, scopeArguments...)
	}
	return conditions, arguments
}

// listFilterHash is the hex SHA-256 of the canonical filter, so a cursor only
// continues the filters it was built for. The raw time expressions stand in
// for the resolved instants, so a relative range keeps paging.
func listFilterHash(filter ListFilter) string {
	input := alertHashInput{
		Statuses:       sortedValues(filter.Statuses),
		Severities:     sortedValues(filter.Severities),
		DetectionIDs:   sortedValues(filter.DetectionIDs),
		Outcomes:       sortedValues(filter.Outcomes),
		Query:          filter.Query,
		FromExpression: filter.FromExpression,
		ToExpression:   filter.ToExpression,
		TimeField:      filter.TimeField,
		Sort:           filter.Sort,
	}
	encoded, _ := json.Marshal(input)
	return paging.HashParts("alerts", string(encoded))
}

// sortedValues returns a sorted copy, so equivalent filters hash alike.
func sortedValues(values []string) []string {
	sorted := append([]string{}, values...)
	slices.Sort(sorted)
	return sorted
}

// invalid builds a ValidationError for a request parameter.
func invalid(parameter, format string, args ...any) paging.ValidationError {
	return paging.ValidationError{Parameter: parameter, Message: fmt.Sprintf(format, args...)}
}

// summary converts a row to the list item shape.
func (row alertSummaryRow) summary() AlertSummary {
	summary := AlertSummary{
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
	if row.CaseID != nil && row.CaseNumber != nil {
		summary.Case = &CaseReference{ID: *row.CaseID, CaseNumber: *row.CaseNumber}
	}
	return summary
}

// sortValue is the column value the active sort orders by.
func (row alertSummaryRow) sortValue(sort string) time.Time {
	if sort == sortCreatedAtAsc {
		return row.CreatedAt.UTC()
	}
	return row.LastEventAt.UTC()
}

// Get returns one alert with its identity, subject, and links.
func (reader *Reader) Get(ctx context.Context, actorUserID string, alertID string) (AlertDetail, error) {
	if !audit.ValidID(alertID) {
		return AlertDetail{}, ErrAlertNotFound
	}
	scope, err := access.LoadScope(ctx, reader.Database, actorUserID)
	if err != nil {
		return AlertDetail{}, err
	}
	query, arguments := selectAlertDetailSQL(scope)
	query += " WHERE alerts.id = ?"
	arguments = append(arguments, alertID)
	if condition, scopeArguments := scope.AlertCondition("alerts"); condition != "" {
		query += " AND " + condition
		arguments = append(arguments, scopeArguments...)
	}
	var row alertDetailRow
	if err := reader.Database.WithContext(ctx).Raw(query, arguments...).Scan(&row).Error; err != nil {
		return AlertDetail{}, fmt.Errorf("get alert: %w", err)
	}
	if row.ID == "" {
		return AlertDetail{}, ErrAlertNotFound
	}
	linkedAlertIDs := row.LinkedAlertIDs
	if linkedAlertIDs == nil {
		linkedAlertIDs = []string{}
	}
	summary := alertSummaryRow{
		ID:               row.ID,
		Title:            row.Title,
		Severity:         row.Severity,
		Status:           row.Status,
		DetectionID:      row.DetectionID,
		DetectionVersion: row.DetectionVersion,
		EvidenceCount:    row.EvidenceCount,
		OccurrenceCount:  row.OccurrenceCount,
		FirstEventAt:     row.FirstEventAt,
		LastEventAt:      row.LastEventAt,
		CreatedAt:        row.CreatedAt,
		Outcome:          row.Outcome,
		ClosureReason:    row.ClosureReason,
		CaseID:           row.CaseID,
		CaseNumber:       row.CaseNumber,
	}
	return AlertDetail{
		AlertSummary:          summary.summary(),
		AlertIdentityHash:     row.AlertIdentityHash,
		IdentitySchemaVersion: row.IdentitySchemaVersion,
		Identity:              RedactIdentity(row.Identity),
		Coalescing:            row.Coalescing,
		Subject:               Redact(row.Subject),
		Details:               RedactDetails(row.Details),
		LastDetectionRunID:    row.LastDetectionRunID,
		LinkedAlertIDs:        linkedAlertIDs,
		CreatedAt:             row.CreatedAt.UTC(),
		UpdatedAt:             row.UpdatedAt.UTC(),
	}, nil
}

// Occurrences returns one cursor page of an alert's occurrences.
func (reader *Reader) Occurrences(
	ctx context.Context, actorUserID string, alertID string, limit *int, cursor string,
) (Page[Occurrence], error) {
	pageLimit, err := paging.NormalizeLimit(limit)
	if err != nil {
		return Page[Occurrence]{}, err
	}
	if !audit.ValidID(alertID) {
		return Page[Occurrence]{}, ErrAlertNotFound
	}

	filterHash := paging.HashParts("alert-occurrences", alertID)
	var key *paging.CursorKey
	if cursor != "" {
		decoded, err := paging.ParseCursor(cursor, filterHash, audit.ValidID)
		if err != nil {
			return Page[Occurrence]{}, err
		}
		key = &decoded
	}
	scope, err := reader.requireVisibleAlert(ctx, actorUserID, alertID)
	if err != nil {
		return Page[Occurrence]{}, err
	}

	condition := ""
	arguments := []any{alertID}
	if key != nil {
		condition = " AND (observed_at, id) > (?, ?)"
		arguments = append(arguments, key.SortValue, key.ID)
	}
	if alertCondition, scopeArguments := scope.AlertCondition("alerts"); alertCondition != "" {
		condition += " AND EXISTS (SELECT 1 FROM alerts WHERE alerts.id = alert_occurrences.alert_id AND " +
			alertCondition + ")"
		arguments = append(arguments, scopeArguments...)
	}
	arguments = append(arguments, pageLimit+1)
	query := `
		SELECT id::text AS id,
		       detection_run_id::text AS detection_run_id,
		       new_evidence_count,
		       first_event_at,
		       last_event_at,
		       observed_at
		FROM alert_occurrences
		WHERE alert_id = ?` + condition + `
		ORDER BY observed_at, id
		LIMIT ?`

	var rows []occurrencePageRow
	if err := reader.Database.WithContext(ctx).Raw(query, arguments...).Scan(&rows).Error; err != nil {
		return Page[Occurrence]{}, fmt.Errorf("list alert occurrences: %w", err)
	}

	rows, nextCursor := paging.TrimPage(rows, pageLimit, filterHash, func(row occurrencePageRow) (time.Time, string) {
		return row.ObservedAt.UTC(), row.ID
	})
	page := Page[Occurrence]{Items: make([]Occurrence, 0, len(rows)), NextCursor: nextCursor, Limit: pageLimit}
	for _, row := range rows {
		page.Items = append(page.Items, Occurrence{
			ID:               row.ID,
			DetectionRunID:   row.DetectionRunID,
			NewEvidenceCount: row.NewEvidenceCount,
			FirstEventAt:     row.FirstEventAt.UTC(),
			LastEventAt:      row.LastEventAt.UTC(),
			ObservedAt:       row.ObservedAt.UTC(),
		})
	}
	return page, nil
}

// Evidence returns one cursor page of an alert's evidence.
func (reader *Reader) Evidence(
	ctx context.Context, actorUserID string, alertID string, limit *int, cursor string,
) (Page[EvidenceItem], error) {
	pageLimit, err := paging.NormalizeLimit(limit)
	if err != nil {
		return Page[EvidenceItem]{}, err
	}
	if !audit.ValidID(alertID) {
		return Page[EvidenceItem]{}, ErrAlertNotFound
	}

	filterHash := paging.HashParts("alert-evidence", alertID)
	var key *paging.CursorKey
	if cursor != "" {
		decoded, err := paging.ParseCursor(cursor, filterHash, validEvidenceID)
		if err != nil {
			return Page[EvidenceItem]{}, err
		}
		key = &decoded
	}
	scope, err := reader.requireVisibleAlert(ctx, actorUserID, alertID)
	if err != nil {
		return Page[EvidenceItem]{}, err
	}

	condition := ""
	arguments := []any{alertID}
	if key != nil {
		// ParseCursor checked the id is ev_ plus 64 hex characters.
		hash, _ := hex.DecodeString(key.ID[len("ev_"):])
		condition = " AND (event_time, source_key_hash) > (?, ?)"
		arguments = append(arguments, key.SortValue, hash)
	}
	if alertCondition, scopeArguments := scope.AlertCondition("alerts"); alertCondition != "" {
		condition += " AND EXISTS (SELECT 1 FROM alerts WHERE alerts.id = alert_evidence.alert_id AND " +
			alertCondition + ")"
		arguments = append(arguments, scopeArguments...)
	}
	arguments = append(arguments, pageLimit+1)
	query := `
		SELECT page.id,
		       page.event_time,
		       page.observed_at,
		       page.source_id,
		       page.fetcher_instance_id,
		       page.source_index,
		       page.source_key_hash,
		       cached.dataset,
		       cached.event
		FROM (
		    SELECT 'ev_' || encode(source_key_hash, 'hex') AS id,
		           event_time,
		           observed_at,
		           document_id AS source_id,
		           fetcher_instance_id,
		           source_index,
		           source_key_hash
		    FROM alert_evidence
		    WHERE alert_id = ?` + condition + `
		    ORDER BY event_time, source_key_hash
		    LIMIT ?
		) AS page
		LEFT JOIN LATERAL (
		    SELECT dataset_events.dataset, dataset_events.event
		    FROM dataset_events
		    WHERE dataset_events.event_time = page.event_time
		      AND dataset_events.source_key_hash = page.source_key_hash
		    ORDER BY dataset_events.dataset
		    LIMIT 1
		) AS cached ON true
		ORDER BY page.event_time, page.source_key_hash`

	var rows []evidencePageRow
	if err := reader.Database.WithContext(ctx).Raw(query, arguments...).Scan(&rows).Error; err != nil {
		return Page[EvidenceItem]{}, fmt.Errorf("list alert evidence: %w", err)
	}

	rows, nextCursor := paging.TrimPage(rows, pageLimit, filterHash, func(row evidencePageRow) (time.Time, string) {
		return row.EventTime.UTC(), row.ID
	})
	page := Page[EvidenceItem]{Items: make([]EvidenceItem, 0, len(rows)), NextCursor: nextCursor, Limit: pageLimit}
	for _, row := range rows {
		item := EvidenceItem{
			ID:                row.ID,
			EventTime:         row.EventTime.UTC(),
			ObservedAt:        row.ObservedAt.UTC(),
			SourceID:          row.SourceID,
			FetcherInstanceID: row.FetcherInstanceID,
			SourceIndex:       row.SourceIndex,
		}
		if row.Dataset != nil {
			var event ocsf.Event
			if err := json.Unmarshal(row.Event, &event); err != nil {
				return Page[EvidenceItem]{}, fmt.Errorf("decode cached event %s: %w", row.ID, err)
			}
			datasetName := *row.Dataset
			redacted := Redact(event)
			item.Dataset = &datasetName
			item.OCSF = &redacted
		}
		page.Items = append(page.Items, item)
	}
	return page, nil
}

// requireVisibleAlert rejects a missing or out-of-scope alert before any page
// or aggregate is read, returning the scope for the page query.
func (reader *Reader) requireVisibleAlert(
	ctx context.Context, actorUserID, alertID string,
) (access.ActorScope, error) {
	scope, err := access.LoadScope(ctx, reader.Database, actorUserID)
	if err != nil {
		return access.ActorScope{}, err
	}
	query := "SELECT EXISTS (SELECT 1 FROM alerts WHERE id = ?"
	arguments := []any{alertID}
	if condition, scopeArguments := scope.AlertCondition("alerts"); condition != "" {
		query += " AND " + condition
		arguments = append(arguments, scopeArguments...)
	}
	query += ")"
	var exists bool
	if err := reader.Database.WithContext(ctx).Raw(query, arguments...).Scan(&exists).Error; err != nil {
		return access.ActorScope{}, fmt.Errorf("check alert: %w", err)
	}
	if !exists {
		return access.ActorScope{}, ErrAlertNotFound
	}
	return scope, nil
}

// RuntimeStatuses reads the runtime status of the given detections. A
// detection without a row is absent from the map.
func RuntimeStatuses(ctx context.Context, db *gorm.DB, detectionIDs []string) (map[string]RuntimeStatus, error) {
	statuses := make(map[string]RuntimeStatus, len(detectionIDs))
	if len(detectionIDs) == 0 {
		return statuses, nil
	}

	array, arguments := database.TextArray(detectionIDs)
	var rows []runtimeRow
	err := db.WithContext(ctx).Raw(`
		SELECT detection_id, status
		FROM detection_runtime
		WHERE detection_id = ANY(`+array+`)`, arguments...).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("read %d detection runtime rows: %w", len(detectionIDs), err)
	}
	for _, row := range rows {
		statuses[row.DetectionID] = RuntimeStatus(row.Status)
	}
	return statuses, nil
}

// validEvidenceID accepts the opaque evidence cursor id: ev_ and 64 lowercase
// hex characters.
func validEvidenceID(id string) bool {
	if !strings.HasPrefix(id, "ev_") || len(id) != len("ev_")+64 {
		return false
	}
	encoded := id[len("ev_"):]
	decoded, err := hex.DecodeString(encoded)
	return err == nil && hex.EncodeToString(decoded) == encoded
}

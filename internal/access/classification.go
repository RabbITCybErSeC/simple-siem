package access

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"gorm.io/gorm"
)

const (
	historicalMappingAuditEventName = "simple_siem.access.historical_mapping_classified"
	maxHistoricalMappingRules       = 100
)

var (
	detectionIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	detectionVersionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
)

type mappingAlertRow struct {
	ID               string `gorm:"column:id"`
	DetectionID      string `gorm:"column:detection_id"`
	DetectionVersion string `gorm:"column:detection_version"`
	Classification   string `gorm:"column:access_classification"`
	Tags             string `gorm:"column:access_tags"`
	Legacy           bool   `gorm:"column:access_legacy_snapshot"`
	Version          int    `gorm:"column:version"`
}

type mappingCaseLink struct {
	CaseID  string `gorm:"column:case_id"`
	AlertID string `gorm:"column:alert_id"`
}

type mappingTargetRow struct {
	AlertID                string `gorm:"column:alert_id"`
	PreviousClassification string `gorm:"column:previous_classification"`
	PreviousTags           string `gorm:"column:previous_tags"`
	NewClassification      string `gorm:"column:new_classification"`
	NewTags                string `gorm:"column:new_tags"`
}

type mappingApplicationRecord struct {
	ID                   string  `gorm:"column:id"`
	ResultingFingerprint *string `gorm:"column:resulting_fingerprint"`
	Rules                string  `gorm:"column:rules"`
	ClassifiedAlerts     int64   `gorm:"column:classified_alerts"`
}

type mappingAppliedRuleRecord struct {
	DetectionID      string   `json:"detectionId"`
	DetectionVersion string   `json:"detectionVersion"`
	AccessTags       []string `json:"accessTags"`
	ClassifiedAlerts int64    `json:"classifiedAlerts"`
}

type mappingPreviewState struct {
	preview          HistoricalMappingPreview
	eligibleAlertIDs [][]string
}

type mappingAlertFingerprint struct {
	ID               string
	DetectionID      string
	DetectionVersion string
	Classification   string
	Tags             string
	Legacy           bool
	Version          int
}

type mappingTargetFingerprint struct {
	AlertID                string
	PreviousClassification string
	PreviousTags           string
	NewClassification      string
	NewTags                string
}

type mappingPreviewFingerprintInput struct {
	State                    string
	Revision                 int64
	Rules                    []HistoricalMappingRule
	Report                   []HistoricalMappingEntry
	UncoveredAlerts          int64
	ResolvableCases          int64
	RemainingUnresolvedCases int64
	Alerts                   []mappingAlertFingerprint
	CaseLinks                []mappingCaseLink
}

type mappingTargetFingerprintInput struct {
	Targets []mappingTargetFingerprint
	Alerts  []mappingAlertFingerprint
}

func fingerprintMappingAlerts(alerts []mappingAlertRow) []mappingAlertFingerprint {
	fingerprints := make([]mappingAlertFingerprint, len(alerts))
	for index, alert := range alerts {
		fingerprints[index] = mappingAlertFingerprint(alert)
	}
	return fingerprints
}

func mappingFingerprint(value any) string {
	encoded, _ := json.Marshal(value)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func normalizeMappingRules(rules []HistoricalMappingRule) ([]HistoricalMappingRule, error) {
	if len(rules) > maxHistoricalMappingRules {
		return nil, fmt.Errorf("%w: at most %d rules are allowed",
			ErrInvalidMapping, maxHistoricalMappingRules)
	}
	normalized := make([]HistoricalMappingRule, 0, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if !detectionIDPattern.MatchString(rule.DetectionID) ||
			!detectionVersionPattern.MatchString(rule.DetectionVersion) {
			return nil, fmt.Errorf("%w: detection %q version %q",
				ErrInvalidMapping, rule.DetectionID, rule.DetectionVersion)
		}
		key := mappingKey(rule.DetectionID, rule.DetectionVersion)
		if _, present := seen[key]; present {
			return nil, fmt.Errorf("%w: duplicate detection %s version %s",
				ErrInvalidMapping, rule.DetectionID, rule.DetectionVersion)
		}
		seen[key] = struct{}{}
		if len(rule.AccessTags) == 0 {
			return nil, fmt.Errorf("%w: mapping tags are required", ErrInvalidTag)
		}
		tags, err := NormalizeTags(rule.AccessTags)
		if err != nil {
			return nil, err
		}
		normalized = append(normalized, HistoricalMappingRule{
			DetectionID: rule.DetectionID, DetectionVersion: rule.DetectionVersion,
			AccessTags: tags,
		})
	}
	slices.SortFunc(normalized, func(left, right HistoricalMappingRule) int {
		if order := strings.Compare(left.DetectionID, right.DetectionID); order != 0 {
			return order
		}
		return strings.Compare(left.DetectionVersion, right.DetectionVersion)
	})
	return normalized, nil
}

func mappingKey(detectionID, detectionVersion string) string {
	return detectionID + "\x00" + detectionVersion
}

// LoadHistoricalMappingPreview reports what explicit legacy mappings would
// cover without writing any snapshot or policy state.
func LoadHistoricalMappingPreview(
	ctx context.Context, database *gorm.DB, rules []HistoricalMappingRule,
) (HistoricalMappingPreview, error) {
	normalized, err := normalizeMappingRules(rules)
	if err != nil {
		return HistoricalMappingPreview{}, err
	}
	var preview HistoricalMappingPreview
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		state, err := loadMappingPreviewState(tx, normalized, false)
		if err != nil {
			return err
		}
		preview = state.preview
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return HistoricalMappingPreview{}, err
	}
	return preview, nil
}

func loadMappingPreviewState(
	database *gorm.DB, normalized []HistoricalMappingRule, lockAlerts bool,
) (mappingPreviewState, error) {
	state, err := readPolicy(database)
	if err != nil {
		return mappingPreviewState{}, err
	}
	preview := HistoricalMappingPreview{
		State:    state.State,
		Revision: state.Revision,
		Rules:    make([]HistoricalMappingEntry, len(normalized)),
	}
	indexByKey := make(map[string]int, len(normalized))
	for index, rule := range normalized {
		indexByKey[mappingKey(rule.DetectionID, rule.DetectionVersion)] = index
		preview.Rules[index] = HistoricalMappingEntry{
			DetectionID:      rule.DetectionID,
			DetectionVersion: rule.DetectionVersion,
			AccessTags:       slices.Clone(rule.AccessTags),
		}
	}

	alertsQuery := `
		SELECT id::text AS id, detection_id, detection_version,
		       access_classification, access_tags::text AS access_tags,
		       access_legacy_snapshot, version
		FROM alerts
		WHERE access_classification <> 'CLASSIFIED'
		ORDER BY id`
	if lockAlerts {
		alertsQuery += " FOR UPDATE"
	}
	var alerts []mappingAlertRow
	if err := database.Raw(alertsQuery).Scan(&alerts).Error; err != nil {
		return mappingPreviewState{}, fmt.Errorf("read unresolved alerts for historical mapping: %w", err)
	}

	eligibleAlertIDs := make([][]string, len(normalized))
	matchedRuleByAlert := make(map[string]int, len(alerts))
	for _, alert := range alerts {
		tags, err := decodeTags(alert.Tags)
		if err != nil {
			return mappingPreviewState{}, fmt.Errorf("decode alert snapshot tags: %w", err)
		}
		eligible := mappingAlertEligible(alert, tags)
		index, covered := indexByKey[mappingKey(alert.DetectionID, alert.DetectionVersion)]
		if eligible && covered {
			preview.Rules[index].UnresolvedAlerts++
			eligibleAlertIDs[index] = append(eligibleAlertIDs[index], alert.ID)
			matchedRuleByAlert[alert.ID] = index
			continue
		}
		if !eligible && covered {
			preview.Rules[index].ExcludedAlerts++
		}
		preview.UncoveredAlerts++
	}

	var caseLinks []mappingCaseLink
	if err := database.Raw(`
		SELECT DISTINCT case_alerts.case_id::text AS case_id,
		       case_alerts.alert_id::text AS alert_id
		FROM case_alerts
		JOIN alerts ON alerts.id = case_alerts.alert_id
		JOIN case_access_requirements ON case_access_requirements.case_id = case_alerts.case_id
		WHERE case_access_requirements.access_classification <> 'CLASSIFIED'
		  AND alerts.access_classification <> 'CLASSIFIED'
		ORDER BY case_id, alert_id`).Scan(&caseLinks).Error; err != nil {
		return mappingPreviewState{}, fmt.Errorf("read unresolved case alert links: %w", err)
	}
	caseCoveredRules := make(map[string]map[int]bool)
	caseResolvable := make(map[string]bool)
	for _, link := range caseLinks {
		if _, seen := caseResolvable[link.CaseID]; !seen {
			caseResolvable[link.CaseID] = true
			caseCoveredRules[link.CaseID] = make(map[int]bool)
		}
		if index, matched := matchedRuleByAlert[link.AlertID]; matched {
			caseCoveredRules[link.CaseID][index] = true
		} else {
			caseResolvable[link.CaseID] = false
		}
	}
	for caseID, ruleIndexes := range caseCoveredRules {
		for index := range ruleIndexes {
			preview.Rules[index].UnresolvedCases++
		}
		if caseResolvable[caseID] {
			preview.ResolvableCases++
		}
	}

	var unresolvedCases int64
	if err := database.Raw(`
		SELECT count(*)
		FROM case_access_requirements
		WHERE access_classification <> 'CLASSIFIED'`).Scan(&unresolvedCases).Error; err != nil {
		return mappingPreviewState{}, fmt.Errorf("count unresolved cases: %w", err)
	}
	preview.RemainingUnresolvedCases = unresolvedCases - preview.ResolvableCases
	if preview.RemainingUnresolvedCases < 0 {
		preview.RemainingUnresolvedCases = 0
	}
	preview.Fingerprint = mappingFingerprint(mappingPreviewFingerprintInput{
		State:                    preview.State,
		Revision:                 preview.Revision,
		Rules:                    normalized,
		Report:                   preview.Rules,
		UncoveredAlerts:          preview.UncoveredAlerts,
		ResolvableCases:          preview.ResolvableCases,
		RemainingUnresolvedCases: preview.RemainingUnresolvedCases,
		Alerts:                   fingerprintMappingAlerts(alerts),
		CaseLinks:                caseLinks,
	})
	return mappingPreviewState{
		preview:          preview,
		eligibleAlertIDs: eligibleAlertIDs,
	}, nil
}

func mappingAlertEligible(alert mappingAlertRow, tags []string) bool {
	return alert.Classification == string(ClassificationUnclassified) &&
		alert.Legacy &&
		len(tags) == 0 &&
		detectionIDPattern.MatchString(alert.DetectionID) &&
		detectionVersionPattern.MatchString(alert.DetectionVersion)
}

// ApplyHistoricalMapping classifies reviewed eligible legacy alerts in PREVIEW.
func ApplyHistoricalMapping(
	ctx context.Context, database *gorm.DB, actor PolicyActor, request HistoricalMappingApplyRequest,
) (HistoricalMappingApplication, error) {
	normalized, err := normalizeMappingRules(request.Rules)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	actor.UserID = strings.ToLower(actor.UserID)
	if !audit.ValidID(actor.UserID) {
		return HistoricalMappingApplication{}, ErrForbidden
	}
	var application HistoricalMappingApplication
	err = database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		applied, err := applyHistoricalMappingTransaction(tx, actor, request, normalized)
		if err != nil {
			return err
		}
		application = applied
		return nil
	})
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	return application, nil
}

func authorizeHistoricalMapping(tx *gorm.DB, actor PolicyActor, request HistoricalMappingApplyRequest) error {
	isAdmin, err := isActiveAdmin(tx, actor.UserID)
	if err != nil {
		return fmt.Errorf("check historical mapping actor: %w", err)
	}
	if !isAdmin {
		return ErrForbidden
	}
	current, err := lockPolicyRow(tx)
	if err != nil {
		return err
	}
	if current.State != PolicyStatePreview {
		return ErrClassificationPreview
	}
	if current.Revision != request.ExpectedRevision {
		return fmt.Errorf("%w: policy is at revision %d, expected %d",
			ErrRevisionConflict, current.Revision, request.ExpectedRevision)
	}
	if !request.ConfirmClassification {
		return ErrMappingConfirmation
	}
	for _, statement := range []string{
		"LOCK TABLE users IN SHARE MODE",
		"LOCK TABLE user_roles IN SHARE MODE",
	} {
		if err := tx.Exec(statement).Error; err != nil {
			return fmt.Errorf("lock historical mapping actor: %w", err)
		}
	}
	isAdmin, err = isActiveAdmin(tx, actor.UserID)
	if err != nil {
		return fmt.Errorf("recheck historical mapping actor: %w", err)
	}
	if !isAdmin {
		return ErrForbidden
	}
	return nil
}

func applyHistoricalMappingTransaction(
	tx *gorm.DB, actor PolicyActor, request HistoricalMappingApplyRequest,
	normalized []HistoricalMappingRule,
) (HistoricalMappingApplication, error) {
	if err := authorizeHistoricalMapping(tx, actor, request); err != nil {
		return HistoricalMappingApplication{}, err
	}
	requestFingerprint := mappingFingerprint(struct {
		ExpectedRevision   int64
		PreviewFingerprint string
		Rules              []HistoricalMappingRule
	}{request.ExpectedRevision, request.PreviewFingerprint, normalized})
	record, found, err := findMappingApplication(tx, requestFingerprint)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	if found {
		return replayMappingApplication(tx, record, normalized)
	}
	state, err := loadMappingPreviewState(tx, normalized, true)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	if state.preview.State != PolicyStatePreview || state.preview.Revision != request.ExpectedRevision {
		return HistoricalMappingApplication{}, ErrRevisionConflict
	}
	if state.preview.Fingerprint != request.PreviewFingerprint {
		return HistoricalMappingApplication{}, ErrPreviewStale
	}
	var total int64
	for _, entry := range state.preview.Rules {
		total += entry.UnresolvedAlerts
	}
	if total == 0 {
		return HistoricalMappingApplication{}, ErrNoEligibleMapping
	}
	return writeHistoricalMapping(tx, actor, request, normalized, requestFingerprint, state, total)
}

func findMappingApplication(
	database *gorm.DB, requestFingerprint string,
) (mappingApplicationRecord, bool, error) {
	var record mappingApplicationRecord
	err := database.Raw(`
		SELECT id::text AS id, resulting_fingerprint, rules::text AS rules,
		       classified_alerts
		FROM access_historical_mapping_applications
		WHERE request_fingerprint = ?`, requestFingerprint).Scan(&record).Error
	if err != nil {
		return mappingApplicationRecord{}, false, fmt.Errorf("find historical mapping application: %w", err)
	}
	if record.ID == "" {
		return mappingApplicationRecord{}, false, nil
	}
	return record, true, nil
}

func insertMappingApplication(
	tx *gorm.DB, actor PolicyActor, request HistoricalMappingApplyRequest,
	requestFingerprint string, appliedRules []mappingAppliedRuleRecord, total int64,
) (string, error) {
	rulesJSON, err := json.Marshal(appliedRules)
	if err != nil {
		return "", fmt.Errorf("encode historical mapping rules: %w", err)
	}
	var applicationID string
	err = tx.Raw(`
		INSERT INTO access_historical_mapping_applications
			(request_fingerprint, rules, actor_user_id, preview_revision, classified_alerts)
		VALUES (?, ?::jsonb, ?, ?, ?)
		RETURNING id::text AS id`,
		requestFingerprint, string(rulesJSON), actor.UserID,
		request.ExpectedRevision, total).Scan(&applicationID).Error
	if err != nil {
		return "", fmt.Errorf("record historical mapping application: %w", err)
	}
	return applicationID, nil
}

func classifyMappingTargets(
	tx *gorm.DB, applicationID string, normalized []HistoricalMappingRule, state mappingPreviewState,
) error {
	for index, rule := range normalized {
		alertIDs := state.eligibleAlertIDs[index]
		if len(alertIDs) == 0 {
			continue
		}
		tagsJSON, err := json.Marshal(rule.AccessTags)
		if err != nil {
			return fmt.Errorf("encode historical mapping tags: %w", err)
		}
		inserted := tx.Exec(`
			INSERT INTO access_historical_mapping_targets
				(application_id, alert_id, previous_classification, previous_tags,
				 new_classification, new_tags)
			SELECT ?, alerts.id, 'UNCLASSIFIED', '[]'::jsonb, 'CLASSIFIED', ?::jsonb
			FROM alerts
			WHERE alerts.id IN ?`, applicationID, string(tagsJSON), alertIDs)
		if inserted.Error != nil {
			return fmt.Errorf("record historical mapping targets: %w", inserted.Error)
		}
		if inserted.RowsAffected != int64(len(alertIDs)) {
			return ErrPreviewStale
		}
		updated := tx.Exec(`
			UPDATE alerts
			SET access_classification = 'CLASSIFIED', access_tags = ?::jsonb
			WHERE id IN ?
			  AND access_classification = 'UNCLASSIFIED'
			  AND access_tags = '[]'::jsonb
			  AND access_legacy_snapshot = true`, string(tagsJSON), alertIDs)
		if updated.Error != nil {
			return fmt.Errorf("classify historical alerts: %w", updated.Error)
		}
		if updated.RowsAffected != int64(len(alertIDs)) {
			return ErrPreviewStale
		}
	}
	return nil
}

func writeHistoricalMapping(
	tx *gorm.DB, actor PolicyActor, request HistoricalMappingApplyRequest,
	normalized []HistoricalMappingRule, requestFingerprint string,
	state mappingPreviewState, total int64,
) (HistoricalMappingApplication, error) {
	appliedRules := make([]mappingAppliedRuleRecord, len(normalized))
	for index, rule := range normalized {
		appliedRules[index] = mappingAppliedRuleRecord{
			DetectionID:      rule.DetectionID,
			DetectionVersion: rule.DetectionVersion,
			AccessTags:       slices.Clone(rule.AccessTags),
			ClassifiedAlerts: int64(len(state.eligibleAlertIDs[index])),
		}
	}
	resultRules, err := validateAppliedRules(appliedRules, normalized, total)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	applicationID, err := insertMappingApplication(
		tx, actor, request, requestFingerprint, appliedRules, total)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	if err := classifyMappingTargets(tx, applicationID, normalized, state); err != nil {
		return HistoricalMappingApplication{}, err
	}
	resultingFingerprint, err := mappingApplicationTargetFingerprint(tx, applicationID)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	finalized := tx.Exec(`
		UPDATE access_historical_mapping_applications
		SET resulting_fingerprint = ?
		WHERE id = ? AND resulting_fingerprint IS NULL`, resultingFingerprint, applicationID)
	if finalized.Error != nil {
		return HistoricalMappingApplication{}, fmt.Errorf("finalize historical mapping application: %w", finalized.Error)
	}
	if finalized.RowsAffected != 1 {
		return HistoricalMappingApplication{}, ErrPreviewStale
	}
	event := historicalMappingAuditEvent(actor, request, applicationID, appliedRules, total)
	if err := audit.Record(tx, event); err != nil {
		return HistoricalMappingApplication{}, fmt.Errorf("%w: %v", ErrPolicyAuditUnavailable, err)
	}
	return HistoricalMappingApplication{
		ClassifiedAlerts: total,
		Rules:            resultRules,
	}, nil
}

func historicalMappingAuditEvent(
	actor PolicyActor, request HistoricalMappingApplyRequest, applicationID string,
	appliedRules []mappingAppliedRuleRecord, total int64,
) audit.Event {
	actorID := actor.UserID
	event := audit.Event{
		EventName:     historicalMappingAuditEventName,
		EventCategory: "AUTHORIZATION",
		EventOutcome:  "SUCCESS",
		ActorType:     "USER",
		ActorID:       &actorID,
		RequestID:     actor.RequestID,
		SourceIP:      normalizeIP(actor.SourceIP),
		TargetType:    "ACCESS_POLICY",
		TargetID:      "access_policy",
		Action:        "classify_historical_alerts",
		Changes: map[string]any{
			"applicationId":      applicationID,
			"previewRevision":    request.ExpectedRevision,
			"previewFingerprint": request.PreviewFingerprint,
			"classifiedAlerts":   total,
			"rules":              appliedRules,
		},
	}
	sessionID := strings.ToLower(actor.SessionID)
	if audit.ValidID(sessionID) {
		event.ActorSessionID = &sessionID
	}
	return event
}

func mappingApplicationTargetFingerprint(database *gorm.DB, applicationID string) (string, error) {
	var targets []mappingTargetRow
	if err := database.Raw(`
		SELECT alert_id::text AS alert_id, previous_classification,
		       previous_tags::text AS previous_tags,
		       new_classification, new_tags::text AS new_tags
		FROM access_historical_mapping_targets
		WHERE application_id = ?
		ORDER BY alert_id`, applicationID).Scan(&targets).Error; err != nil {
		return "", fmt.Errorf("read historical mapping targets: %w", err)
	}
	alertIDs := make([]string, 0, len(targets))
	fingerprintTargets := make([]mappingTargetFingerprint, len(targets))
	for index, target := range targets {
		alertIDs = append(alertIDs, target.AlertID)
		fingerprintTargets[index] = mappingTargetFingerprint(target)
	}
	var alerts []mappingAlertRow
	if len(alertIDs) > 0 {
		if err := database.Raw(`
			SELECT id::text AS id, detection_id, detection_version,
			       access_classification, access_tags::text AS access_tags,
			       access_legacy_snapshot, version
			FROM alerts
			WHERE id IN ?
			ORDER BY id`, alertIDs).Scan(&alerts).Error; err != nil {
			return "", fmt.Errorf("read classified alert targets: %w", err)
		}
	}
	return mappingFingerprint(mappingTargetFingerprintInput{
		Targets: fingerprintTargets,
		Alerts:  fingerprintMappingAlerts(alerts),
	}), nil
}

func replayMappingApplication(
	database *gorm.DB, record mappingApplicationRecord, normalized []HistoricalMappingRule,
) (HistoricalMappingApplication, error) {
	if record.ResultingFingerprint == nil {
		return HistoricalMappingApplication{}, ErrPreviewStale
	}
	var appliedRules []mappingAppliedRuleRecord
	if err := json.Unmarshal([]byte(record.Rules), &appliedRules); err != nil {
		return HistoricalMappingApplication{}, fmt.Errorf("decode historical mapping rules: %w", err)
	}
	resultRules, err := validateAppliedRules(appliedRules, normalized, record.ClassifiedAlerts)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	currentFingerprint, err := mappingApplicationTargetFingerprint(database, record.ID)
	if err != nil {
		return HistoricalMappingApplication{}, err
	}
	if currentFingerprint != *record.ResultingFingerprint {
		return HistoricalMappingApplication{}, ErrPreviewStale
	}
	return HistoricalMappingApplication{
		Replayed:         true,
		ClassifiedAlerts: record.ClassifiedAlerts,
		Rules:            resultRules,
	}, nil
}

func validateAppliedRules(
	applied []mappingAppliedRuleRecord, normalized []HistoricalMappingRule, total int64,
) ([]HistoricalMappingAppliedRule, error) {
	if len(applied) != len(normalized) {
		return nil, ErrPreviewStale
	}
	rules := make([]HistoricalMappingAppliedRule, len(applied))
	var summed int64
	for index, record := range applied {
		want := normalized[index]
		if record.DetectionID != want.DetectionID ||
			record.DetectionVersion != want.DetectionVersion ||
			!slices.Equal(record.AccessTags, want.AccessTags) ||
			record.ClassifiedAlerts < 0 {
			return nil, ErrPreviewStale
		}
		summed += record.ClassifiedAlerts
		rules[index] = HistoricalMappingAppliedRule{
			DetectionID:      record.DetectionID,
			DetectionVersion: record.DetectionVersion,
			AccessTags:       slices.Clone(record.AccessTags),
			ClassifiedAlerts: record.ClassifiedAlerts,
		}
	}
	if summed != total {
		return nil, ErrPreviewStale
	}
	return rules, nil
}

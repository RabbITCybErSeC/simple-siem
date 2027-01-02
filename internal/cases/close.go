package cases

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/audit"
	"github.com/RabbITCybErSeC/simple-siem/internal/outbox"
	"gorm.io/gorm"
)

// Close closes one case for actor and returns the updated detail.
func (service *Service) Close(ctx context.Context, actor Actor, caseID string, request CloseRequest) (CaseDetail, error) {
	caseID = strings.ToLower(caseID)
	if !audit.ValidID(caseID) {
		return CaseDetail{}, ErrCaseNotFound
	}
	if request.Version < 1 {
		return CaseDetail{}, invalid("version", "version must be at least 1")
	}
	conclusion, err := validateCloseInput(request.Outcome, request.ClosureReason, request.Conclusion)
	if err != nil {
		return CaseDetail{}, err
	}
	dispositions, err := validateDispositions(request.AlertDispositions)
	if err != nil {
		return CaseDetail{}, err
	}
	request.AlertDispositions = dispositions
	request.Conclusion = conclusion

	var detail CaseDetail
	err = service.database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := service.closeCase(tx, actor, caseID, request); err != nil {
			return err
		}
		scope, scopeErr := access.LoadScope(ctx, tx, actor.UserID)
		if scopeErr != nil {
			return scopeErr
		}
		var loadErr error
		detail, loadErr = loadCaseDetail(tx, scope, "cases.id = ?", caseID)
		return loadErr
	})
	if err != nil {
		return CaseDetail{}, err
	}
	return detail, nil
}

// BulkClose closes each case in its own transaction, in request order.
func (service *Service) BulkClose(ctx context.Context, actor Actor, request BulkCloseRequest) ([]BulkCloseResult, error) {
	conclusion, err := validateCloseInput(request.Outcome, request.ClosureReason, request.Conclusion)
	if err != nil {
		return nil, err
	}
	bulkCases, err := validateBulkCases(request.Cases)
	if err != nil {
		return nil, err
	}
	request.Conclusion = conclusion

	results := make([]BulkCloseResult, 0, len(bulkCases))
	for _, bulkCase := range bulkCases {
		result := BulkCloseResult{CaseID: bulkCase.ID}
		closeRequest := CloseRequest{
			Outcome:       request.Outcome,
			ClosureReason: request.ClosureReason,
			Conclusion:    request.Conclusion,
			Version:       bulkCase.Version,
		}
		closeErr := service.database.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			return service.closeCase(tx, actor, bulkCase.ID, closeRequest)
		})
		switch {
		case closeErr == nil:
			result.Status = BulkStatusClosed
			summary, summaryErr := service.bulkCaseSummary(ctx, actor.UserID, bulkCase.ID)
			if summaryErr != nil {
				return nil, summaryErr
			}
			result.Case = summary
		case errors.Is(closeErr, ErrVersionConflict) || errors.Is(closeErr, ErrCaseClosed):
			result.Status = BulkStatusVersionConflict
			if errors.Is(closeErr, ErrCaseClosed) {
				result.Status = BulkStatusStateConflict
			}
			summary, summaryErr := service.bulkCaseSummary(ctx, actor.UserID, bulkCase.ID)
			if summaryErr != nil {
				return nil, summaryErr
			}
			result.Case = summary
		case errors.Is(closeErr, ErrCaseNotFound):
			result.Status = BulkStatusNotFound
		case errors.Is(closeErr, ErrForbidden), errors.Is(closeErr, ErrAccessDenied):
			result.Status = BulkStatusForbidden
		default:
			return nil, closeErr
		}
		results = append(results, result)
	}
	return results, nil
}

// bulkCaseSummary reads the summary a refused bulk close returns, only when
// the case is still visible to the actor.
func (service *Service) bulkCaseSummary(
	ctx context.Context, actorUserID, caseID string,
) (*CaseSummary, error) {
	scope, err := access.LoadScope(ctx, service.database, actorUserID)
	if err != nil {
		return nil, err
	}
	query := selectCaseSummary + " WHERE cases.id = ?"
	arguments := []any{caseID}
	if condition, scopeArguments := scope.CaseCondition("cases.id", access.ActionCaseRead); condition != "" {
		query += " AND " + condition
		arguments = append(arguments, scopeArguments...)
	}
	var row summaryRow
	err = service.database.WithContext(ctx).Raw(query, arguments...).Scan(&row).Error
	if err != nil {
		return nil, fmt.Errorf("read case summary: %w", err)
	}
	if row.ID == "" {
		return nil, nil
	}
	summary := row.summary()
	return &summary, nil
}

// closeCase closes one case inside tx. Alerts are locked before the case row
// because an alert application locks the alert and then the case; the reverse
// order would deadlock.
func (service *Service) closeCase(tx *gorm.DB, actor Actor, caseID string, request CloseRequest) error {
	state, err := access.LockPolicy(tx)
	if err != nil {
		return err
	}
	scope := access.ActorScope{}
	if state == access.PolicyStateActive {
		scope, err = access.LoadScope(transactionContext(tx), tx, actor.UserID)
		if err != nil {
			return err
		}
	}

	var allowed bool
	err = tx.Raw(`
		SELECT EXISTS (
			SELECT 1
			FROM users
			JOIN user_roles ON user_roles.user_id = users.id
			JOIN role_permissions ON role_permissions.role_name = user_roles.role_name
			WHERE users.id = ? AND users.status = 'ACTIVE'
			  AND role_permissions.permission = 'case:close'
		)`, actor.UserID).Scan(&allowed).Error
	if err != nil {
		return fmt.Errorf("check close actor: %w", err)
	}
	if !allowed {
		return ErrForbidden
	}

	var alertIDs []string
	if scope.Active() {
		alertIDs, err = lockCaseAlerts(tx, caseID)
		if err != nil {
			return err
		}
	} else {
		err = tx.Raw(
			"SELECT alert_id::text AS alert_id FROM case_alerts WHERE case_id = ? ORDER BY alert_id", caseID,
		).Scan(&alertIDs).Error
		if err != nil {
			return fmt.Errorf("read case alerts: %w", err)
		}
	}

	if scope.Active() {
		var lockedCaseID string
		err = tx.Raw("SELECT id::text AS id FROM cases WHERE id = ? FOR UPDATE", caseID).
			Scan(&lockedCaseID).Error
		if err != nil {
			return fmt.Errorf("lock case for access check: %w", err)
		}
		if lockedCaseID == "" {
			return ErrCaseNotFound
		}
		if err := requireCaseAction(transactionContext(tx), tx, scope, caseID, access.ActionCaseClose); err != nil {
			return err
		}
	}

	if _, err := alerts.Close(tx, alertIDs); err != nil {
		return err
	}

	var current caseRow
	err = tx.Raw(`
		SELECT id::text AS id, case_number, status, version
		FROM cases
		WHERE id = ?
		FOR UPDATE`, caseID).Scan(&current).Error
	if err != nil {
		return fmt.Errorf("lock case: %w", err)
	}
	if current.ID == "" {
		return ErrCaseNotFound
	}
	if !transitionAllowed(current.Status, StatusClosed, TriggerClose) {
		return ErrCaseClosed
	}
	if current.Version != request.Version {
		return ErrVersionConflict
	}

	for _, disposition := range request.AlertDispositions {
		if !slices.Contains(alertIDs, disposition.AlertID) {
			return invalid("alertDispositions", "alert %q is not one of the case's alerts", disposition.AlertID)
		}
	}

	err = tx.Exec(`
		UPDATE cases
		SET status = 'CLOSED',
		    outcome = ?,
		    closure_reason = ?,
		    conclusion = ?,
		    closed_at = clock_timestamp(),
		    closed_by = ?,
		    last_activity_at = greatest(cases.last_activity_at, clock_timestamp()),
		    updated_at = now(),
		    version = version + 1
		WHERE id = ?`,
		request.Outcome, request.ClosureReason, request.Conclusion, actor.UserID, caseID,
	).Error
	if err != nil {
		return fmt.Errorf("close case: %w", err)
	}

	err = tx.Exec(
		"UPDATE case_alerts SET outcome = ?, closure_reason = ? WHERE case_id = ?",
		request.Outcome, request.ClosureReason, caseID,
	).Error
	if err != nil {
		return fmt.Errorf("set case alert dispositions: %w", err)
	}
	overrides := make([]map[string]any, 0, len(request.AlertDispositions))
	for _, disposition := range request.AlertDispositions {
		err = tx.Exec(
			"UPDATE case_alerts SET outcome = ?, closure_reason = ? WHERE case_id = ? AND alert_id = ?",
			disposition.Outcome, disposition.ClosureReason, caseID, disposition.AlertID,
		).Error
		if err != nil {
			return fmt.Errorf("set alert disposition: %w", err)
		}
		overrides = append(overrides, map[string]any{
			"alertId":       disposition.AlertID,
			"outcome":       disposition.Outcome,
			"closureReason": disposition.ClosureReason,
		})
	}

	changes := map[string]any{
		"from":          current.Status,
		"to":            StatusClosed,
		"outcome":       request.Outcome,
		"closureReason": request.ClosureReason,
		"alertCount":    len(alertIDs),
		"overrides":     overrides,
	}
	if err := audit.Record(tx, userCaseAuditEvent(actor, caseID, eventCaseClosed, "close", changes)); err != nil {
		return err
	}

	if err := outbox.Record(tx, userCaseEvent(outbox.TypeCaseClosed, caseID, actor.UserID, map[string]any{
		"caseId":        caseID,
		"caseNumber":    current.CaseNumber,
		"outcome":       request.Outcome,
		"closureReason": request.ClosureReason,
		"alertCount":    len(alertIDs),
		"link":          service.caseLink(current.CaseNumber),
	})); err != nil {
		return err
	}

	return nil
}

func transactionContext(tx *gorm.DB) context.Context {
	if tx != nil && tx.Statement != nil && tx.Statement.Context != nil {
		return tx.Statement.Context
	}
	return context.Background()
}

// validateCloseInput checks the outcome, reason, and conclusion every close
// shares and returns the trimmed conclusion that is stored.
func validateCloseInput(outcome, closureReason, conclusion string) (string, error) {
	if _, ok := validOutcomes[outcome]; !ok {
		return "", invalid("outcome", "outcome %q is not MALICIOUS or ACCEPTED", outcome)
	}
	if !validClosureReason(closureReason) {
		return "", invalid("closureReason", "closureReason %q is not a client closure reason", closureReason)
	}

	conclusion = strings.TrimSpace(conclusion)
	if !utf8.ValidString(conclusion) {
		return "", invalid("conclusion", "conclusion must be valid UTF-8")
	}
	count := utf8.RuneCountInString(conclusion)
	if count < 1 || count > MaxConclusionRunes {
		return "", invalid("conclusion", "conclusion must be 1 to %d characters after trimming", MaxConclusionRunes)
	}
	for _, character := range conclusion {
		if character == '\t' || character == '\n' || character == '\r' {
			continue
		}
		if unicode.IsControl(character) {
			return "", invalid("conclusion", "conclusion must not hold control characters")
		}
		// Bidi embeddings, overrides, and isolates reorder how the text
		// displays, so the stored conclusion could read unlike its bytes.
		if (character >= 0x202A && character <= 0x202E) ||
			(character >= 0x2066 && character <= 0x2069) {
			return "", invalid("conclusion", "conclusion must not hold bidirectional controls")
		}
	}
	return conclusion, nil
}

// validClosureReason reports whether a client may send reason.
func validClosureReason(reason string) bool {
	switch reason {
	case ClosureReasonFalsePositive, ClosureReasonBenignTruePositive,
		ClosureReasonAuthorizedActivity, ClosureReasonDuplicate,
		ClosureReasonInsufficientEvidence, ClosureReasonConfirmedThreat,
		ClosureReasonOther:
		return true
	default:
		return false
	}
}

// validateDispositions checks the per-alert overrides of one close and returns
// them with their alert ids in the database's canonical lower-case form.
func validateDispositions(dispositions []AlertDisposition) ([]AlertDisposition, error) {
	if len(dispositions) > MaxAlertDispositions {
		return nil, invalid("alertDispositions", "alertDispositions accepts at most %d items", MaxAlertDispositions)
	}
	normalized := make([]AlertDisposition, len(dispositions))
	for index, disposition := range dispositions {
		disposition.AlertID = strings.ToLower(disposition.AlertID)
		normalized[index] = disposition
	}
	seen := make(map[string]struct{}, len(normalized))
	for _, disposition := range normalized {
		if !audit.ValidID(disposition.AlertID) {
			return nil, invalid("alertDispositions", "alert ids must be UUIDs")
		}
		if _, duplicate := seen[disposition.AlertID]; duplicate {
			return nil, invalid("alertDispositions", "alert %q is listed twice", disposition.AlertID)
		}
		seen[disposition.AlertID] = struct{}{}
		if _, ok := validOutcomes[disposition.Outcome]; !ok {
			return nil, invalid("alertDispositions", "outcome %q is not MALICIOUS or ACCEPTED", disposition.Outcome)
		}
		if !validClosureReason(disposition.ClosureReason) {
			return nil, invalid("alertDispositions", "closureReason %q is not a client closure reason", disposition.ClosureReason)
		}
	}
	return normalized, nil
}

// validateBulkCases checks the case list of one bulk close and returns it with
// its ids in the database's canonical lower-case form.
func validateBulkCases(bulkCases []BulkCloseCase) ([]BulkCloseCase, error) {
	if len(bulkCases) < 1 || len(bulkCases) > MaxBulkCloseCases {
		return nil, invalid("cases", "cases must hold 1 to %d items", MaxBulkCloseCases)
	}
	normalized := make([]BulkCloseCase, len(bulkCases))
	for index, bulkCase := range bulkCases {
		bulkCase.ID = strings.ToLower(bulkCase.ID)
		normalized[index] = bulkCase
	}
	seen := make(map[string]struct{}, len(normalized))
	for _, bulkCase := range normalized {
		if !audit.ValidID(bulkCase.ID) {
			return nil, invalid("cases", "case ids must be UUIDs")
		}
		if _, duplicate := seen[bulkCase.ID]; duplicate {
			return nil, invalid("cases", "case %q is listed twice", bulkCase.ID)
		}
		seen[bulkCase.ID] = struct{}{}
		if bulkCase.Version < 1 {
			return nil, invalid("cases", "each version must be at least 1")
		}
	}
	return normalized, nil
}

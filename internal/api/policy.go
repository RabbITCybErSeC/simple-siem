package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/RabbITCybErSeC/simple-siem/internal/access"
	"github.com/RabbITCybErSeC/simple-siem/internal/auth"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	maxPolicyRequestBodyBytes   = 96 << 10
	maxPreviewFingerprintLength = 128
	maxHistoricalMappingRules   = 100
)

type policyHandler struct {
	database *gorm.DB
	auth     *auth.Service
	logger   *slog.Logger
}

type policyDraftRequest struct {
	ExpectedRevision *int64         `json:"expectedRevision"`
	YAML             *string        `json:"yaml"`
	Policy           *access.Policy `json:"policy"`
}

type policyApplyRequest struct {
	ExpectedRevision   *int64         `json:"expectedRevision"`
	PreviewFingerprint *string        `json:"previewFingerprint"`
	YAML               *string        `json:"yaml"`
	Policy             *access.Policy `json:"policy"`
}

type policyActivationRequest struct {
	ExpectedRevision       *int64  `json:"expectedRevision"`
	PreviewFingerprint     *string `json:"previewFingerprint"`
	ConfirmAccessLoss      *bool   `json:"confirmAccessLoss"`
	ConfirmWritersUpgraded *bool   `json:"confirmWritersUpgraded"`
}

type historicalMappingPreviewRequest struct {
	Rules *[]historicalMappingRuleRequest `json:"rules"`
}

type historicalMappingRuleRequest struct {
	DetectionID      *string   `json:"detectionId"`
	DetectionVersion *string   `json:"detectionVersion"`
	AccessTags       *[]string `json:"accessTags"`
}

type historicalMappingApplyRequest struct {
	ExpectedRevision      *int64                          `json:"expectedRevision"`
	PreviewFingerprint    *string                         `json:"previewFingerprint"`
	Rules                 *[]historicalMappingRuleRequest `json:"rules"`
	ConfirmClassification *bool                           `json:"confirmClassification"`
}

type accessPolicyResponse struct {
	State                 string                    `json:"state"`
	Revision              int64                     `json:"revision"`
	UpdatedAt             string                    `json:"updatedAt"`
	UpdatedBy             *string                   `json:"updatedBy"`
	ActivatedAt           *string                   `json:"activatedAt"`
	ActivatedBy           *string                   `json:"activatedBy"`
	ActivationFingerprint *string                   `json:"activationFingerprint"`
	Policy                access.Policy             `json:"policy"`
	YAML                  string                    `json:"yaml"`
	ActivationPreview     activationPreviewResponse `json:"activationPreview"`
}

type activationInventoryResponse struct {
	Alerts []alertInventoryResponse `json:"alerts"`
	Cases  []caseInventoryResponse  `json:"cases"`
}

type alertInventoryResponse struct {
	DetectionID      string   `json:"detectionId"`
	DetectionVersion string   `json:"detectionVersion"`
	Classification   string   `json:"classification"`
	Tags             []string `json:"tags"`
	Count            int64    `json:"count"`
}

type caseInventoryResponse struct {
	DetectionID    string   `json:"detectionId"`
	Classification string   `json:"classification"`
	Tags           []string `json:"tags"`
	Count          int64    `json:"count"`
}

type activationAffectedAccountResponse struct {
	UserID        string   `json:"userId"`
	DisplayName   string   `json:"displayName"`
	Roles         []string `json:"roles"`
	DeniedActions []string `json:"deniedActions"`
}

type activationPreviewResponse struct {
	Revision         int64                               `json:"revision"`
	Fingerprint      string                              `json:"fingerprint"`
	Inventory        activationInventoryResponse         `json:"inventory"`
	UnresolvedAlerts int64                               `json:"unresolvedAlerts"`
	UnresolvedCases  int64                               `json:"unresolvedCases"`
	AffectedAccounts []activationAffectedAccountResponse `json:"affectedAccounts"`
}

type policyGrantResponse struct {
	Role       string `json:"role"`
	AccessTag  string `json:"accessTag"`
	Permission string `json:"permission"`
}

type policyDiffResponse struct {
	AddedRoles    []string              `json:"addedRoles"`
	RemovedRoles  []string              `json:"removedRoles"`
	AddedGrants   []policyGrantResponse `json:"addedGrants"`
	RemovedGrants []policyGrantResponse `json:"removedGrants"`
}

type policyAccountImpactResponse struct {
	UserID        string                `json:"userId"`
	DisplayName   string                `json:"displayName"`
	Roles         []string              `json:"roles"`
	AddedGrants   []policyGrantResponse `json:"addedGrants"`
	RemovedGrants []policyGrantResponse `json:"removedGrants"`
}

type policyPreviewResponse struct {
	Status           string                        `json:"status"`
	Revision         int64                         `json:"revision"`
	ExpectedRevision int64                         `json:"expectedRevision"`
	Proposed         access.Policy                 `json:"proposed"`
	YAML             string                        `json:"yaml"`
	Diff             policyDiffResponse            `json:"diff"`
	AffectedAccounts []policyAccountImpactResponse `json:"affectedAccounts"`
	Fingerprint      string                        `json:"fingerprint"`
}

type historicalMappingEntryResponse struct {
	DetectionID      string   `json:"detectionId"`
	DetectionVersion string   `json:"detectionVersion"`
	AccessTags       []string `json:"accessTags"`
	UnresolvedAlerts int64    `json:"unresolvedAlerts"`
	UnresolvedCases  int64    `json:"unresolvedCases"`
	ExcludedAlerts   int64    `json:"excludedAlerts"`
}

type historicalMappingPreviewResponse struct {
	State                    string                           `json:"state"`
	Revision                 int64                            `json:"revision"`
	Fingerprint              string                           `json:"fingerprint"`
	Rules                    []historicalMappingEntryResponse `json:"rules"`
	UncoveredAlerts          int64                            `json:"uncoveredAlerts"`
	ResolvableCases          int64                            `json:"resolvableCases"`
	RemainingUnresolvedCases int64                            `json:"remainingUnresolvedCases"`
}

type historicalMappingAppliedRuleResponse struct {
	DetectionID      string   `json:"detectionId"`
	DetectionVersion string   `json:"detectionVersion"`
	AccessTags       []string `json:"accessTags"`
	ClassifiedAlerts int64    `json:"classifiedAlerts"`
}

type historicalMappingApplyResponse struct {
	Replayed         bool                                   `json:"replayed"`
	ClassifiedAlerts int64                                  `json:"classifiedAlerts"`
	Rules            []historicalMappingAppliedRuleResponse `json:"rules"`
	Snapshot         accessPolicyResponse                   `json:"snapshot"`
}

func (handler policyHandler) get(c *gin.Context) {
	snapshot, err := handler.loadSnapshot(c.Request.Context())
	if err != nil {
		handler.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, snapshot)
}

func (handler policyHandler) preview(c *gin.Context) {
	var request policyDraftRequest
	if !decodeJSONBodyLimit(c, &request, maxPolicyRequestBodyBytes) {
		return
	}
	expectedRevision, ok := policyExpectedRevision(c, request.ExpectedRevision)
	if !ok {
		return
	}
	policy, ok := handler.parseDraft(c, request.YAML, request.Policy)
	if !ok {
		return
	}
	preview, err := access.PreviewPolicyChange(c.Request.Context(), handler.database, expectedRevision, policy)
	if err != nil {
		handler.writeError(c, err)
		return
	}
	formatted, err := access.FormatPolicyYAML(preview.Proposed)
	if err != nil {
		handler.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, newPolicyPreviewResponse(preview, expectedRevision, string(formatted)))
}

func (handler policyHandler) apply(c *gin.Context) {
	var request policyApplyRequest
	if !decodeJSONBodyLimit(c, &request, maxPolicyRequestBodyBytes) {
		return
	}
	expectedRevision, ok := policyExpectedRevision(c, request.ExpectedRevision)
	if !ok {
		return
	}
	fingerprint, ok := policyFingerprint(c, request.PreviewFingerprint)
	if !ok {
		return
	}
	policy, ok := handler.parseDraft(c, request.YAML, request.Policy)
	if !ok {
		return
	}
	actor := c.MustGet(ActorKey).(auth.Actor)
	client := clientInfo(c)
	_, err := access.ApplyPolicy(c.Request.Context(), handler.database, access.PolicyActor{
		UserID: actor.UserID, SessionID: actor.SessionID,
		RequestID: client.RequestID, SourceIP: client.IP,
	}, expectedRevision, fingerprint, policy)
	if err != nil {
		handler.writeError(c, err)
		return
	}
	snapshot, err := handler.loadSnapshot(c.Request.Context())
	if err != nil {
		handler.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, snapshot)
}

func (handler policyHandler) activate(c *gin.Context) {
	var request policyActivationRequest
	if !decodeJSONBodyLimit(c, &request, maxPolicyRequestBodyBytes) {
		return
	}
	expectedRevision, ok := policyExpectedRevision(c, request.ExpectedRevision)
	if !ok {
		return
	}
	fingerprint, ok := policyFingerprint(c, request.PreviewFingerprint)
	if !ok {
		return
	}
	if request.ConfirmAccessLoss == nil || request.ConfirmWritersUpgraded == nil {
		invalidParameter(c, "confirmations")
		return
	}
	actor := c.MustGet(ActorKey).(auth.Actor)
	_, err := access.ActivatePolicy(c.Request.Context(), handler.database, actor.UserID, access.ActivationRequest{
		ExpectedRevision:       expectedRevision,
		PreviewFingerprint:     fingerprint,
		ConfirmAccessLoss:      *request.ConfirmAccessLoss,
		ConfirmWritersUpgraded: *request.ConfirmWritersUpgraded,
	})
	if err != nil {
		handler.writeError(c, err)
		return
	}
	snapshot, err := handler.loadSnapshot(c.Request.Context())
	if err != nil {
		handler.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, snapshot)
}

func (handler policyHandler) historicalMappingPreview(c *gin.Context) {
	var request historicalMappingPreviewRequest
	if !decodeJSONBodyLimit(c, &request, maxPolicyRequestBodyBytes) {
		return
	}
	rules, ok := parseHistoricalMappingRules(c, request.Rules)
	if !ok {
		return
	}
	preview, err := access.LoadHistoricalMappingPreview(c.Request.Context(), handler.database, rules)
	if err != nil {
		handler.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, newHistoricalMappingPreviewResponse(preview))
}

func (handler policyHandler) historicalMappingApply(c *gin.Context) {
	var request historicalMappingApplyRequest
	if !decodeJSONBodyLimit(c, &request, maxPolicyRequestBodyBytes) {
		return
	}
	expectedRevision, ok := policyExpectedRevision(c, request.ExpectedRevision)
	if !ok {
		return
	}
	fingerprint, ok := policyFingerprint(c, request.PreviewFingerprint)
	if !ok {
		return
	}
	rules, ok := parseHistoricalMappingRules(c, request.Rules)
	if !ok {
		return
	}
	actor := c.MustGet(ActorKey).(auth.Actor)
	client := clientInfo(c)
	application, err := access.ApplyHistoricalMapping(c.Request.Context(), handler.database, access.PolicyActor{
		UserID: actor.UserID, SessionID: actor.SessionID,
		RequestID: client.RequestID, SourceIP: client.IP,
	}, access.HistoricalMappingApplyRequest{
		ExpectedRevision:      expectedRevision,
		PreviewFingerprint:    fingerprint,
		Rules:                 rules,
		ConfirmClassification: request.ConfirmClassification != nil && *request.ConfirmClassification,
	})
	if err != nil {
		handler.writeError(c, err)
		return
	}
	snapshot, err := handler.loadSnapshot(c.Request.Context())
	if err != nil {
		handler.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, newHistoricalMappingApplyResponse(application, snapshot))
}

func parseHistoricalMappingRules(
	c *gin.Context, input *[]historicalMappingRuleRequest,
) ([]access.HistoricalMappingRule, bool) {
	if input == nil || len(*input) > maxHistoricalMappingRules {
		invalidParameter(c, "rules")
		return nil, false
	}
	rules := make([]access.HistoricalMappingRule, 0, len(*input))
	for _, rule := range *input {
		if rule.DetectionID == nil || rule.DetectionVersion == nil || rule.AccessTags == nil {
			invalidParameter(c, "rules")
			return nil, false
		}
		rules = append(rules, access.HistoricalMappingRule{
			DetectionID: *rule.DetectionID, DetectionVersion: *rule.DetectionVersion,
			AccessTags: *rule.AccessTags,
		})
	}
	return rules, true
}

func (handler policyHandler) loadSnapshot(ctx context.Context) (accessPolicyResponse, error) {
	snapshot, err := access.LoadPolicySnapshot(ctx, handler.database)
	if err != nil {
		return accessPolicyResponse{}, err
	}
	state := snapshot.State
	response := accessPolicyResponse{
		State:                 state.State,
		Revision:              state.Revision,
		UpdatedAt:             state.UpdatedAt.UTC().Format(time.RFC3339),
		UpdatedBy:             state.UpdatedBy,
		ActivatedAt:           formatOptionalTime(state.ActivatedAt),
		ActivatedBy:           state.ActivatedBy,
		ActivationFingerprint: state.ActivationFingerprint,
		Policy:                snapshot.Policy,
		YAML:                  snapshot.YAML,
		ActivationPreview:     newActivationPreviewResponse(snapshot.Preview),
	}
	return response, nil
}

func (handler policyHandler) parseDraft(c *gin.Context, yamlText *string, policy *access.Policy) (access.Policy, bool) {
	if (yamlText == nil) == (policy == nil) {
		writeError(c, http.StatusBadRequest, codeValidationError, "provide exactly one of yaml or policy")
		return access.Policy{}, false
	}
	var parsed access.Policy
	var err error
	if yamlText != nil {
		parsed, err = access.ParsePolicyYAML([]byte(*yamlText))
	} else {
		parsed, err = access.NormalizePolicy(*policy)
	}
	if err != nil {
		handler.writeError(c, err)
		return access.Policy{}, false
	}
	return parsed, true
}

func (handler policyHandler) writeError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, access.ErrForbidden):
		writeError(c, http.StatusForbidden, codeForbidden, "administrator role required")
	case errors.Is(err, access.ErrRevisionConflict):
		writeError(c, http.StatusConflict, codeVersionConflict, "the access policy changed; refresh the preview and try again")
	case errors.Is(err, access.ErrPreviewStale):
		writeError(c, http.StatusConflict, codeVersionConflict, "the policy preview is out of date; refresh the preview and try again")
	case errors.Is(err, access.ErrPolicyAlreadyActive):
		writeError(c, http.StatusConflict, codeStateConflict, "scoped enforcement is already active")
	case errors.Is(err, access.ErrPolicyUnchanged):
		writeError(c, http.StatusConflict, codeStateConflict, "the access policy has no changes to apply")
	case errors.Is(err, access.ErrRoleInUse):
		writeError(c, http.StatusConflict, codeStateConflict, err.Error())
	case errors.Is(err, access.ErrConfirmationsRequired):
		writeError(c, http.StatusBadRequest, codeValidationError, "both activation confirmations are required")
	case errors.Is(err, access.ErrMappingConfirmation):
		writeError(c, http.StatusBadRequest, codeValidationError, err.Error())
	case errors.Is(err, access.ErrClassificationPreview):
		writeError(c, http.StatusConflict, codeStateConflict, err.Error())
	case errors.Is(err, access.ErrNoEligibleMapping):
		writeError(c, http.StatusConflict, codeStateConflict, err.Error())
	case errors.Is(err, access.ErrPolicyAuditUnavailable):
		handler.logger.Error("policy audit unavailable",
			"request_id", c.GetString(RequestIDKey),
			"error", err,
		)
		writeError(c, http.StatusServiceUnavailable, codeAuditUnavailable, "policy audit is unavailable")
	case errors.Is(err, access.ErrInvalidPolicyYAML),
		errors.Is(err, access.ErrInvalidPolicy),
		errors.Is(err, access.ErrUnsupportedPolicyVersion),
		errors.Is(err, access.ErrInvalidTag),
		errors.Is(err, access.ErrInvalidAction),
		errors.Is(err, access.ErrGrantExceedsCeiling),
		errors.Is(err, access.ErrUnknownRole),
		errors.Is(err, access.ErrPolicyTooLarge),
		errors.Is(err, access.ErrInvalidMapping):
		writeError(c, http.StatusBadRequest, codeValidationError, err.Error())
	default:
		internalError(c, handler.logger, err)
	}
}

func policyExpectedRevision(c *gin.Context, revision *int64) (int64, bool) {
	if revision == nil || *revision < 1 {
		invalidParameter(c, "expectedRevision")
		return 0, false
	}
	return *revision, true
}

func policyFingerprint(c *gin.Context, fingerprint *string) (string, bool) {
	if fingerprint == nil || *fingerprint == "" || len(*fingerprint) > maxPreviewFingerprintLength {
		invalidParameter(c, "previewFingerprint")
		return "", false
	}
	return *fingerprint, true
}

func formatOptionalTime(value *time.Time) *string {
	if value == nil {
		return nil
	}
	formatted := value.UTC().Format(time.RFC3339)
	return &formatted
}

func newActivationPreviewResponse(preview access.Preview) activationPreviewResponse {
	alerts := make([]alertInventoryResponse, 0, len(preview.Inventory.Alerts))
	for _, entry := range preview.Inventory.Alerts {
		alerts = append(alerts, alertInventoryResponse{
			DetectionID: entry.DetectionID, DetectionVersion: entry.DetectionVersion,
			Classification: string(entry.Classification), Tags: nonNilPolicyStrings(entry.Tags), Count: entry.Count,
		})
	}
	cases := make([]caseInventoryResponse, 0, len(preview.Inventory.Cases))
	for _, entry := range preview.Inventory.Cases {
		cases = append(cases, caseInventoryResponse{
			DetectionID: entry.DetectionID, Classification: string(entry.Classification),
			Tags: nonNilPolicyStrings(entry.Tags), Count: entry.Count,
		})
	}
	accounts := make([]activationAffectedAccountResponse, 0, len(preview.AffectedAccounts))
	for _, account := range preview.AffectedAccounts {
		denied := make([]string, 0, len(account.DeniedActions))
		for _, action := range account.DeniedActions {
			denied = append(denied, string(action))
		}
		accounts = append(accounts, activationAffectedAccountResponse{
			UserID: account.UserID, DisplayName: account.DisplayName,
			Roles: nonNilPolicyStrings(account.Roles), DeniedActions: denied,
		})
	}
	return activationPreviewResponse{
		Revision:    preview.State.Revision,
		Fingerprint: preview.Fingerprint,
		Inventory: activationInventoryResponse{
			Alerts: alerts, Cases: cases,
		},
		UnresolvedAlerts: preview.UnresolvedAlerts,
		UnresolvedCases:  preview.UnresolvedCases,
		AffectedAccounts: accounts,
	}
}

func newPolicyPreviewResponse(
	preview access.PolicyPreview, expectedRevision int64, yamlText string,
) policyPreviewResponse {
	status := "applicable"
	if preview.Stale {
		status = "stale"
	} else if preview.Diff.IsEmpty() {
		status = "unchanged"
	}
	accounts := make([]policyAccountImpactResponse, 0, len(preview.AffectedAccounts))
	for _, account := range preview.AffectedAccounts {
		accounts = append(accounts, policyAccountImpactResponse{
			UserID: account.UserID, DisplayName: account.DisplayName,
			Roles:         nonNilPolicyStrings(account.Roles),
			AddedGrants:   newPolicyGrantResponses(account.AddedGrants),
			RemovedGrants: newPolicyGrantResponses(account.RemovedGrants),
		})
	}
	return policyPreviewResponse{
		Status:           status,
		Revision:         preview.State.Revision,
		ExpectedRevision: expectedRevision,
		Proposed:         preview.Proposed,
		YAML:             yamlText,
		Diff: policyDiffResponse{
			AddedRoles:    nonNilPolicyStrings(preview.Diff.AddedRoles),
			RemovedRoles:  nonNilPolicyStrings(preview.Diff.RemovedRoles),
			AddedGrants:   newPolicyGrantResponses(preview.Diff.AddedGrants),
			RemovedGrants: newPolicyGrantResponses(preview.Diff.RemovedGrants),
		},
		AffectedAccounts: accounts,
		Fingerprint:      preview.Fingerprint,
	}
}

func newPolicyGrantResponses(grants []access.Grant) []policyGrantResponse {
	responses := make([]policyGrantResponse, 0, len(grants))
	for _, grant := range grants {
		responses = append(responses, policyGrantResponse{
			Role: grant.Role, AccessTag: grant.AccessTag, Permission: string(grant.Permission),
		})
	}
	return responses
}

func newHistoricalMappingPreviewResponse(preview access.HistoricalMappingPreview) historicalMappingPreviewResponse {
	rules := make([]historicalMappingEntryResponse, 0, len(preview.Rules))
	for _, rule := range preview.Rules {
		rules = append(rules, historicalMappingEntryResponse{
			DetectionID: rule.DetectionID, DetectionVersion: rule.DetectionVersion,
			AccessTags:       nonNilPolicyStrings(rule.AccessTags),
			UnresolvedAlerts: rule.UnresolvedAlerts, UnresolvedCases: rule.UnresolvedCases,
			ExcludedAlerts: rule.ExcludedAlerts,
		})
	}
	return historicalMappingPreviewResponse{
		State: preview.State, Revision: preview.Revision, Fingerprint: preview.Fingerprint,
		Rules:                    rules,
		UncoveredAlerts:          preview.UncoveredAlerts,
		ResolvableCases:          preview.ResolvableCases,
		RemainingUnresolvedCases: preview.RemainingUnresolvedCases,
	}
}

func newHistoricalMappingApplyResponse(
	application access.HistoricalMappingApplication, snapshot accessPolicyResponse,
) historicalMappingApplyResponse {
	rules := make([]historicalMappingAppliedRuleResponse, 0, len(application.Rules))
	for _, rule := range application.Rules {
		rules = append(rules, historicalMappingAppliedRuleResponse{
			DetectionID: rule.DetectionID, DetectionVersion: rule.DetectionVersion,
			AccessTags:       nonNilPolicyStrings(rule.AccessTags),
			ClassifiedAlerts: rule.ClassifiedAlerts,
		})
	}
	return historicalMappingApplyResponse{
		Replayed:         application.Replayed,
		ClassifiedAlerts: application.ClassifiedAlerts,
		Rules:            rules,
		Snapshot:         snapshot,
	}
}

func nonNilPolicyStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

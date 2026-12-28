package ocsf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/ocsf/ocsf-toolkit/enrichment"
	"github.com/ocsf/ocsf-toolkit/eventpipeline"
	"github.com/ocsf/ocsf-toolkit/jsonio"
	"github.com/ocsf/ocsf-toolkit/validation"
)

// ValidationError is one problem found in an event.
type ValidationError struct {
	Path    string
	Message string
}

func (validationError ValidationError) Error() string {
	return validationError.Path + ": " + validationError.Message
}

var validationState struct {
	once     sync.Once
	pipeline *eventpipeline.Pipeline
	err      error
}

func validationPipeline() (*eventpipeline.Pipeline, error) {
	validationState.once.Do(func() {
		schema, issues, err := loadSchema()
		if err != nil {
			validationState.err = fmt.Errorf("load OCSF schema: %w", err)
			return
		}
		if len(issues) != 0 {
			validationState.err = fmt.Errorf("load OCSF schema: %d initialization issues", len(issues))
			return
		}
		validationState.pipeline, validationState.err = eventpipeline.NewPipeline(
			eventpipeline.WithSchema(schema),
			eventpipeline.WithEnumSiblings(enrichment.Add),
			eventpipeline.WithObservables(enrichment.Add),
			eventpipeline.WithValidation(
				eventpipeline.WithValidationLevel(validation.AttributeRequiredMissing, validation.LevelError),
				eventpipeline.WithValidationLevel(validation.AttributeEnumValueUnknown, validation.LevelError),
				eventpipeline.WithValidationLevel(validation.TypeUIDIncorrect, validation.LevelError),
				eventpipeline.WithValidationLevel(validation.AttributeRecommendedMissing, validation.LevelWarning),
			),
		)
	})
	return validationState.pipeline, validationState.err
}

// EnrichAndValidate enriches event with OCSF enum siblings and observables,
// validates it against the pinned OCSF schema and domain invariants, and
// returns the enriched event alongside sorted validation errors.
func EnrichAndValidate(event Event) (Event, []ValidationError) {
	if event.IsZero() {
		return event, []ValidationError{{Path: "class_uid", Message: "is required"}}
	}
	object, err := eventToObject(event)
	if err != nil {
		return event, []ValidationError{{Path: "event", Message: err.Error()}}
	}
	pipeline, err := validationPipeline()
	if err != nil {
		return event, []ValidationError{{Path: "event", Message: err.Error()}}
	}
	result, err := pipeline.ProcessEvent(object)
	if err != nil {
		return event, []ValidationError{processingError(err)}
	}
	enriched, err := objectToEvent(object)
	if err != nil {
		return event, []ValidationError{{Path: "event", Message: err.Error()}}
	}
	problems := append(toolkitErrors(result), domainErrors(enriched)...)
	return enriched, finalizeValidationErrors(problems)
}

// Validate reports validation errors for event without returning the enriched
// event.
func Validate(event Event) []ValidationError {
	_, problems := EnrichAndValidate(event)
	return problems
}

func eventToObject(event Event) (map[string]any, error) {
	encoded, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	return jsonio.DecodeObject(bytes.NewReader(encoded))
}

func objectToEvent(object map[string]any) (Event, error) {
	encoded, err := json.Marshal(object)
	if err != nil {
		return Event{}, err
	}
	var event Event
	if err := json.Unmarshal(encoded, &event); err != nil {
		return Event{}, err
	}
	return event, nil
}

func processingError(err error) ValidationError {
	var issueError *eventpipeline.ProcessingIssueError
	if errors.As(err, &issueError) {
		if path, ok := issueError.Issue().Details["attribute_path"].(string); ok && path != "" {
			return ValidationError{Path: path, Message: err.Error()}
		}
		return ValidationError{Path: "class_uid", Message: err.Error()}
	}
	return ValidationError{Path: "event", Message: err.Error()}
}

func toolkitErrors(result eventpipeline.ProcessingResult) []ValidationError {
	var problems []ValidationError
	for _, finding := range result.Validation().Findings {
		if finding.Level != validation.LevelError {
			continue
		}
		path := ""
		if attributePath, ok := finding.Details["attribute_path"].(string); ok {
			path = attributePath
		}
		problems = append(problems, ValidationError{Path: path, Message: finding.Message})
	}
	return problems
}

func finalizeValidationErrors(problems []ValidationError) []ValidationError {
	seen := make(map[string]bool, len(problems))
	deduplicated := problems[:0]
	for _, problem := range problems {
		if seen[problem.Path] {
			continue
		}
		seen[problem.Path] = true
		deduplicated = append(deduplicated, problem)
	}
	slices.SortStableFunc(deduplicated, func(first, second ValidationError) int {
		return strings.Compare(first.Path, second.Path)
	})
	return deduplicated
}

func domainErrors(event Event) []ValidationError {
	var problems []ValidationError
	add := func(path, message string) {
		problems = append(problems, ValidationError{Path: path, Message: message})
	}

	base := event.baseEvent()
	if base == nil {
		add("time", "is required")
		return problems
	}
	if base.Time == 0 {
		add("time", "is required")
	}
	expectedTypeUID := TypeUID(int64(base.ClassUID)*100 + int64(base.ActivityID))
	if base.TypeUID != expectedTypeUID {
		add("type_uid", fmt.Sprintf("must equal class_uid*100 + activity_id (%d)", expectedTypeUID))
	}

	auth, _ := event.AsAuthentication()
	for _, check := range []struct {
		path      string
		value     string
		canonical func(string) (string, error)
		message   string
	}{
		{"actor.user.name", base.Actor.User.Name, parseUserID, "must be a canonical user id"},
		{"src_endpoint.hostname", endpointHostname(auth, true), parseHostname, "must be a canonical hostname"},
		{"dst_endpoint.hostname", endpointHostname(auth, false), parseHostname, "must be a canonical hostname"},
		{"user.name", authUserName(auth), parseUserID, "must be a canonical user id"},
	} {
		if check.value == "" {
			continue
		}
		canonical, err := check.canonical(check.value)
		if err != nil {
			add(check.path, err.Error())
			continue
		}
		if canonical != check.value {
			add(check.path, check.message)
		}
	}
	for _, check := range []struct {
		path  string
		value string
	}{
		{"src_endpoint.ip", endpointIP(auth, true)},
		{"dst_endpoint.ip", endpointIP(auth, false)},
	} {
		if check.value == "" {
			continue
		}
		canonical, err := parseIP(check.value)
		if err != nil {
			add(check.path, err.Error())
			continue
		}
		if canonical != check.value {
			add(check.path, fmt.Sprintf("must be the canonical form %s", quoteValue(canonical)))
		}
	}

	if auth != nil && (auth.ActivityID == ActivityLogon || auth.ActivityID == ActivityLogoff) {
		if auth.User.Name == "" {
			add("user.name", "is required")
		}
		if auth.DstEndpoint.Hostname == "" && auth.DstEndpoint.IP == "" {
			add("dst_endpoint.hostname", "one of dst_endpoint.hostname, dst_endpoint.ip is required")
		}
		if auth.ActivityID == ActivityLogon && auth.StatusID == StatusUnknown {
			add("status_id", "is required for logon")
		}
	}

	classUID := ClassBaseEvent
	if auth != nil {
		classUID = ClassAuthentication
	}
	eventPointer := &event
	for _, field := range Fields(classUID) {
		switch field.Kind {
		case KindString, KindUserID, KindHostname:
			value, ok := field.Get(eventPointer)
			if !ok {
				continue
			}
			if len(value) > maxValueBytes {
				add(field.Path, fmt.Sprintf("value is longer than %d bytes", maxValueBytes))
			}
		}
	}
	for key, rawValue := range base.Unmapped {
		path := "unmapped." + key
		if !unmappedKeyPattern.MatchString(key) {
			add(path, "must match "+unmappedKeyPattern.String())
		}
		if value, ok := rawValue.(string); ok && len(value) > maxValueBytes {
			add(path, fmt.Sprintf("value is longer than %d bytes", maxValueBytes))
		}
	}
	return problems
}

func authUserName(auth *Authentication) string {
	if auth == nil {
		return ""
	}
	return auth.User.Name
}

func endpointHostname(auth *Authentication, source bool) string {
	if auth == nil {
		return ""
	}
	if source {
		return auth.SrcEndpoint.Hostname
	}
	return auth.DstEndpoint.Hostname
}

func endpointIP(auth *Authentication, source bool) string {
	if auth == nil {
		return ""
	}
	if source {
		return auth.SrcEndpoint.IP
	}
	return auth.DstEndpoint.IP
}

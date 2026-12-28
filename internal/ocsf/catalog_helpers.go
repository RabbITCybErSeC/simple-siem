package ocsf

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const maxValueBytes = 4096

var unmappedKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

var (
	errNilEvent        = errors.New("event is nil")
	errWrongEventClass = errors.New("event has a different OCSF class")
)

// Kind is how the catalog parses and normalizes a field value.
type Kind string

const (
	KindString    Kind = "string"
	KindUserID    Kind = "user_id"
	KindHostname  Kind = "hostname"
	KindIP        Kind = "ip"
	KindPort      Kind = "port"
	KindTimestamp Kind = "timestamp"
	KindEnum      Kind = "enum"
)

// Field is one catalog entry. Paths are resolved through the catalog, with an
// explicit getter and setter per field and no reflection.
type Field struct {
	Path   string
	Kind   Kind
	Values []string // allowed values when Kind is KindEnum
	Get    func(event eventClass) (string, bool)
	Set    func(event eventClass, value string) error
}

type eventClass interface {
	catalogBaseEvent() *BaseEvent
	catalogAuthentication() *Authentication
}

type integer interface {
	~int | ~int64
}

func parseUserID(raw string) (string, error) {
	value, err := normalize(raw)
	if err != nil {
		return "", err
	}
	value = strings.ToLower(value)
	if err := checkLength(value); err != nil {
		return "", err
	}
	return value, nil
}

func parseHostname(raw string) (string, error) {
	value, err := normalize(raw)
	if err != nil {
		return "", err
	}
	value = strings.TrimSuffix(strings.ToLower(value), ".")
	if err := checkLength(value); err != nil {
		return "", err
	}
	for _, character := range value {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return "", errors.New("hostname must not contain whitespace or control characters")
		}
	}
	return value, nil
}

func parseIP(raw string) (string, error) {
	value, err := normalize(raw)
	if err != nil {
		return "", err
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("must be an IP address, got %s", quoteValue(value))
	}
	if address.Zone() != "" {
		return "", fmt.Errorf("IP address must not have a zone, got %s", quoteValue(value))
	}
	return address.Unmap().String(), nil
}

func parsePort(raw string) (int, error) {
	value, err := normalize(raw)
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 0 || port > 65535 {
		return 0, fmt.Errorf("must be a port number between 0 and 65535, got %s", quoteValue(value))
	}
	return port, nil
}

func parseTimestamp(raw string) (int64, error) {
	value, err := normalize(raw)
	if err != nil {
		return 0, err
	}
	if timestamp, err := time.Parse(time.RFC3339, value); err == nil {
		return timestamp.UTC().UnixMilli(), nil
	}
	if milliseconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		return milliseconds, nil
	}
	return 0, fmt.Errorf("must be RFC 3339 or epoch milliseconds, got %s", quoteValue(value))
}

func setString(target *string, raw string) error {
	value, err := normalize(raw)
	if err != nil {
		return err
	}
	*target = value
	return nil
}

func setUserID(target *string, raw string) error {
	value, err := parseUserID(raw)
	if err != nil {
		return err
	}
	*target = value
	return nil
}

func setHostname(target *string, raw string) error {
	value, err := parseHostname(raw)
	if err != nil {
		return err
	}
	*target = value
	return nil
}

func setIP(target *string, raw string) error {
	value, err := parseIP(raw)
	if err != nil {
		return err
	}
	*target = value
	return nil
}

func setPort(target *int, raw string) error {
	value, err := parsePort(raw)
	if err != nil {
		return err
	}
	*target = value
	return nil
}

func setTimestamp(target *int64, raw string) error {
	value, err := parseTimestamp(raw)
	if err != nil {
		return err
	}
	*target = value
	return nil
}

func setEnum[T integer](target *T, values []string, raw string) error {
	value, err := normalize(raw)
	if err != nil {
		return err
	}
	if !slices.Contains(values, value) {
		return fmt.Errorf("must be one of %s, got %s", strings.Join(values, ", "), quoteValue(value))
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return fmt.Errorf("must be an integer, got %s", quoteValue(value))
	}
	*target = T(parsed)
	return nil
}

func enumText[T integer](value T, required bool) (string, bool) {
	if !required && value == 0 {
		return "", false
	}
	return strconv.FormatInt(int64(value), 10), true
}

func normalize(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if err := checkLength(value); err != nil {
		return "", err
	}
	return value, nil
}

func checkLength(value string) error {
	if len(value) > maxValueBytes {
		return fmt.Errorf("value is longer than %d bytes", maxValueBytes)
	}
	return nil
}

func quoteValue(value string) string {
	const limit = 64
	if len(value) > limit {
		value = value[:limit]
	}
	return strconv.Quote(value)
}

func nonEmpty(value string) (string, bool) {
	return value, value != ""
}

func portValue(port int) (string, bool) {
	if port == 0 {
		return "", false
	}
	return strconv.Itoa(port), true
}

func timestampValue(timestamp int64) (string, bool) {
	if timestamp == 0 {
		return "", false
	}
	return strconv.FormatInt(timestamp, 10), true
}

func catalogBaseFor(event eventClass, classUID ClassUID) *BaseEvent {
	if event == nil {
		return nil
	}
	switch classUID {
	case ClassBaseEvent:
		return event.catalogBaseEvent()
	case ClassAuthentication:
		if authentication := event.catalogAuthentication(); authentication != nil {
			return &authentication.BaseEvent
		}
	}
	return nil
}

func unmappedField(classUID ClassUID, key string) Field {
	return Field{
		Path: "unmapped." + key,
		Kind: KindString,
		Get: func(event eventClass) (string, bool) {
			base := catalogBaseFor(event, classUID)
			if base == nil {
				return "", false
			}
			value, ok := base.Unmapped[key]
			if !ok {
				return "", false
			}
			text, ok := value.(string)
			return text, ok && text != ""
		},
		Set: func(event eventClass, raw string) error {
			base := catalogBaseFor(event, classUID)
			if base == nil {
				return errWrongEventClass
			}
			value, err := normalize(raw)
			if err != nil {
				return err
			}
			if base.Unmapped == nil {
				base.Unmapped = make(map[string]any)
			}
			base.Unmapped[key] = value
			return nil
		},
	}
}

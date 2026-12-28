package ocsf

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func validLogonEvent(t *testing.T) Event {
	t.Helper()
	event := NewAuthentication(time.Date(2026, time.May, 11, 10, 1, 0, 0, time.UTC), ActivityLogon)
	auth, ok := event.AsAuthentication()
	if !ok {
		t.Fatal("event is not Authentication")
	}
	auth.User = User{Name: "alice"}
	auth.DstEndpoint = NetworkEndpoint{Hostname: "web01"}
	auth.SrcEndpoint = NetworkEndpoint{IP: "203.0.113.7"}
	auth.StatusID = StatusFailure
	auth.StatusDetail = "Failed password"
	auth.Metadata.Product = Product{VendorName: "OpenSSH", Name: "sshd"}
	return event
}

func TestEnrichAndValidateValidAuthentication(t *testing.T) {
	event := validLogonEvent(t)
	enriched, problems := EnrichAndValidate(event)
	if len(problems) != 0 {
		t.Fatalf("EnrichAndValidate errors = %v, want none", problems)
	}
	auth, ok := enriched.AsAuthentication()
	if !ok {
		t.Fatal("enriched event is not Authentication")
	}
	if auth.StatusID != StatusFailure || auth.Status != "Failure" {
		t.Fatalf("status = (%d, %q), want (Failure, Failure)", auth.StatusID, auth.Status)
	}
	if auth.ActivityID != ActivityLogon || auth.ActivityName != "Logon" {
		t.Fatalf("activity = (%d, %q), want (Logon, Logon)", auth.ActivityID, auth.ActivityName)
	}
	if auth.ClassUID != ClassAuthentication || auth.ClassName != "Authentication" {
		t.Fatalf("class = (%d, %q), want (Authentication, Authentication)", auth.ClassUID, auth.ClassName)
	}
	if auth.CategoryName != "Identity & Access Management" {
		t.Fatalf("category_name = %q", auth.CategoryName)
	}
	if auth.TypeName != "Authentication: Logon" {
		t.Fatalf("type_name = %q", auth.TypeName)
	}
	if auth.Severity != "Informational" {
		t.Fatalf("severity = %q, want Informational", auth.Severity)
	}
	if len(auth.Observables) == 0 {
		t.Fatal("enriched event has no observables")
	}
	foundUser := false
	for _, observable := range auth.Observables {
		if observable.Name == "user.name" && observable.Value == "alice" {
			foundUser = true
		}
	}
	if !foundUser {
		t.Fatalf("observables = %#v, want user.name alice", auth.Observables)
	}
	if enriched.ClassUID() != ClassAuthentication || enriched.TypeUID() != TypeAuthenticationLogon {
		t.Fatalf("class/type = (%d, %d)", enriched.ClassUID(), enriched.TypeUID())
	}
	if !enriched.EventTime().Equal(event.EventTime()) {
		t.Fatalf("EventTime changed: got %v want %v", enriched.EventTime(), event.EventTime())
	}
}

func TestEnrichAndValidateEnrichesLogoffStatus(t *testing.T) {
	event := NewAuthentication(time.Date(2026, time.May, 11, 10, 1, 0, 0, time.UTC), ActivityLogoff)
	auth, _ := event.AsAuthentication()
	auth.User = User{Name: "alice"}
	auth.DstEndpoint = NetworkEndpoint{IP: "203.0.113.7"}
	enriched, problems := EnrichAndValidate(event)
	if len(problems) != 0 {
		t.Fatalf("EnrichAndValidate errors = %v, want none", problems)
	}
	auth, _ = enriched.AsAuthentication()
	if auth.ActivityName != "Logoff" {
		t.Fatalf("ActivityName = %q, want Logoff", auth.ActivityName)
	}
	if auth.ClassUID != ClassAuthentication {
		t.Fatalf("ClassUID = %d", auth.ClassUID)
	}
}

func TestValidateInvalidEventReturnsSortedErrors(t *testing.T) {
	event := validLogonEvent(t)
	auth, _ := event.AsAuthentication()
	auth.User.Name = ""
	auth.TypeUID = TypeAuthenticationLogoff

	problems := Validate(event)
	if len(problems) < 2 {
		t.Fatalf("Validate errors = %v, want at least two", problems)
	}
	paths := make([]string, len(problems))
	for index, problem := range problems {
		paths[index] = problem.Path
	}
	if !slices.IsSorted(paths) {
		t.Fatalf("paths not sorted: %v", paths)
	}
	if !slices.Contains(paths, "user.name") {
		t.Errorf("paths = %v, want user.name", paths)
	}
	if !slices.Contains(paths, "type_uid") {
		t.Errorf("paths = %v, want type_uid", paths)
	}
	for _, problem := range problems {
		if problem.Message == "" {
			t.Errorf("empty message for %s", problem.Path)
		}
	}
}

func TestValidateDomainInvariants(t *testing.T) {
	base := func(t *testing.T) Event {
		t.Helper()
		event := validLogonEvent(t)
		return event
	}

	tests := []struct {
		name     string
		mutate   func(*Event)
		wantPath string
	}{
		{
			name: "non-canonical user name",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.User.Name = "Alice"
			},
			wantPath: "user.name",
		},
		{
			name: "non-canonical hostname",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.DstEndpoint.Hostname = "WEB01."
			},
			wantPath: "dst_endpoint.hostname",
		},
		{
			name: "non-canonical IP",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.SrcEndpoint.IP = "203.0.113.007"
			},
			wantPath: "src_endpoint.ip",
		},
		{
			name: "invalid IP",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.SrcEndpoint.IP = "not-an-ip"
			},
			wantPath: "src_endpoint.ip",
		},
		{
			name: "missing destination endpoint",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.DstEndpoint = NetworkEndpoint{}
			},
			wantPath: "dst_endpoint.hostname",
		},
		{
			name: "missing status for logon",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.StatusID = StatusUnknown
			},
			wantPath: "status_id",
		},
		{
			name: "zero time",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.Time = 0
			},
			wantPath: "time",
		},
		{
			name: "missing metadata version",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.Metadata.Version = ""
			},
			wantPath: "metadata.version",
		},
		{
			name: "invalid enum",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.StatusID = StatusID(7)
			},
			wantPath: "status_id",
		},
		{
			name: "overlong string",
			mutate: func(event *Event) {
				auth, _ := event.AsAuthentication()
				auth.StatusDetail = strings.Repeat("a", maxValueBytes+1)
			},
			wantPath: "status_detail",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := base(t)
			test.mutate(&event)
			problems := Validate(event)
			found := false
			for _, problem := range problems {
				if problem.Path == test.wantPath {
					found = true
				}
			}
			if !found {
				t.Fatalf("Validate errors = %v, want path %s", problems, test.wantPath)
			}
		})
	}
}

func TestValidateMissingUserAndTypeUIDExactly(t *testing.T) {
	event := validLogonEvent(t)
	auth, _ := event.AsAuthentication()
	auth.User.Name = ""
	auth.TypeUID = TypeBaseEventUnknown
	problems := Validate(event)
	paths := make([]string, len(problems))
	for index, problem := range problems {
		paths[index] = problem.Path
	}
	if !slices.IsSorted(paths) {
		t.Fatalf("paths not sorted: %v", paths)
	}
	for _, want := range []string{"type_uid", "user.name"} {
		if !slices.Contains(paths, want) {
			t.Fatalf("paths = %v, want %s", paths, want)
		}
	}
}

func TestValidateZeroEvent(t *testing.T) {
	var event Event
	problems := Validate(event)
	if len(problems) != 1 || problems[0].Path != "class_uid" {
		t.Fatalf("Validate(zero) = %v, want class_uid error", problems)
	}
	enriched, problems := EnrichAndValidate(event)
	if !enriched.IsZero() || len(problems) != 1 {
		t.Fatalf("EnrichAndValidate(zero) = (%v, %v)", enriched, problems)
	}
}

func TestValidateConcurrentUse(t *testing.T) {
	event := validLogonEvent(t)
	var group sync.WaitGroup
	errs := make(chan []ValidationError, 8)
	for index := 0; index < 8; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, problems := EnrichAndValidate(event)
			errs <- problems
		}()
	}
	group.Wait()
	close(errs)
	for problems := range errs {
		if len(problems) != 0 {
			t.Fatalf("concurrent EnrichAndValidate errors = %v", problems)
		}
	}
}

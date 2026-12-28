package detection

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/RabbITCybErSeC/simple-siem/internal/alerts"
	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/ocsf"
	"gorm.io/gorm"
)

// Registry is the validated set of compiled detections. Manifests holds every
// compiled detection by id, Registrations holds the original registration by
// the same id, and Inactive holds the warning for detections whose input no
// loaded pipeline writes.
type Registry struct {
	Manifests     map[string]config.DetectionManifest
	Registrations map[string]Registration
	Inactive      map[string]string

	consumers map[string][]string
}

// Consumers lists the active detections that read a dataset, sorted by id. An
// unread dataset has no consumers, never nil.
func (registry Registry) Consumers(datasetName string) []string {
	consumers := registry.consumers[datasetName]
	if consumers == nil {
		return []string{}
	}
	return consumers
}

// Statuses returns every detection's runtime status by id. A detection without
// a runtime row gets its manifest's initial status.
func Statuses(ctx context.Context, db *gorm.DB, registry Registry) (map[string]string, error) {
	ids := slices.Sorted(maps.Keys(registry.Manifests))
	runtimeStatuses, err := alerts.RuntimeStatuses(ctx, db, ids)
	if err != nil {
		return nil, err
	}
	statuses := make(map[string]string, len(registry.Manifests))
	for id, manifest := range registry.Manifests {
		status := runtimeStatuses[id]
		if status == "" {
			status = alerts.RuntimeStatus(manifest.InitialStatus)
		}
		statuses[id] = string(status)
	}
	return statuses, nil
}

// ValidateRegistrations parses and validates every compiled detection, then
// checks the active ones against the loaded pipelines. Catalog problems are
// hard errors whatever the configuration. A detection whose input dataset no
// pipeline writes is inactive instead: the product binary must not reject a
// config directory that omits an example detection's dataset.
func ValidateRegistrations(registrations []Registration, files config.Files) (Registry, error) {
	written := make(map[string]bool)
	for _, pipeline := range files.Pipelines {
		for datasetName := range pipeline.Outputs {
			written[datasetName] = true
		}
	}

	registry := Registry{
		Manifests:     make(map[string]config.DetectionManifest, len(registrations)),
		Registrations: make(map[string]Registration, len(registrations)),
		Inactive:      make(map[string]string),
		consumers:     make(map[string][]string),
	}
	active := make([]config.DetectionManifest, 0, len(registrations))
	seen := make(map[string]bool, len(registrations))
	var problems []error

	for index, registration := range registrations {
		manifest, err := config.ParseDetectionManifest(registration.Manifest)
		if err != nil {
			problems = append(problems, fmt.Errorf("registration %d: %w", index, err))
			continue
		}
		if registration.Logic == nil {
			problems = append(problems, fmt.Errorf("detection %q: logic is nil", manifest.ID))
		}
		if seen[manifest.ID] {
			problems = append(problems, fmt.Errorf("detection %q: duplicate detection id", manifest.ID))
			continue
		}
		seen[manifest.ID] = true
		problems = append(problems, catalogProblems(manifest)...)
		registry.Manifests[manifest.ID] = manifest
		registry.Registrations[manifest.ID] = registration

		missingInput := ""
		for _, input := range manifest.Inputs {
			if !written[input.Dataset] {
				missingInput = input.Dataset
				break
			}
		}
		if missingInput != "" {
			registry.Inactive[manifest.ID] = fmt.Sprintf(
				"detection %s inactive: input dataset %s not configured", manifest.ID, missingInput)
			continue
		}
		active = append(active, manifest)
		readDatasets := make(map[string]bool, len(manifest.Inputs))
		for _, input := range manifest.Inputs {
			if readDatasets[input.Dataset] {
				continue
			}
			readDatasets[input.Dataset] = true
			registry.consumers[input.Dataset] = append(registry.consumers[input.Dataset], manifest.ID)
		}
	}

	for datasetName := range registry.consumers {
		slices.Sort(registry.consumers[datasetName])
	}

	if err := config.ValidateDetections(files, active); err != nil {
		problems = append(problems, err)
	}
	if err := errors.Join(problems...); err != nil {
		return Registry{}, err
	}
	return registry, nil
}

// catalogProblems checks the manifest against the OCSF catalog and enum values.
// It runs for every detection, active or not.
func catalogProblems(manifest config.DetectionManifest) []error {
	var problems []error
	classUIDs := make([]ocsf.ClassUID, 0, len(manifest.Inputs))
	seenClass := make(map[ocsf.ClassUID]bool, len(manifest.Inputs))
	for inputIndex, input := range manifest.Inputs {
		for typeIndex, typeUID := range input.TypeUIDs {
			if !ocsf.TypeUID(typeUID).Valid() {
				problems = append(problems, fmt.Errorf(
					"detection %q: inputs[%d].typeUids[%d]: invalid OCSF type_uid %d",
					manifest.ID, inputIndex, typeIndex, typeUID))
				continue
			}
			classUID := ocsf.ClassUID(typeUID / 100)
			if !seenClass[classUID] {
				seenClass[classUID] = true
				classUIDs = append(classUIDs, classUID)
			}
		}
	}
	for fieldIndex, field := range manifest.Alerting.IdentityFields {
		for _, classUID := range classUIDs {
			if _, ok := ocsf.Lookup(classUID, field.Path); !ok {
				problems = append(problems, fmt.Errorf(
					"detection %q: alerting.identityFields[%d].path %q is not in the OCSF catalog",
					manifest.ID, fieldIndex, field.Path))
				break
			}
		}
		if field.Fallback != "" {
			for _, classUID := range classUIDs {
				if _, ok := ocsf.Lookup(classUID, field.Fallback); !ok {
					problems = append(problems, fmt.Errorf(
						"detection %q: alerting.identityFields[%d].fallback %q is not in the OCSF catalog",
						manifest.ID, fieldIndex, field.Fallback))
					break
				}
			}
		}
	}
	return problems
}

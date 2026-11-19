package scheduler

import "context"

// maintenanceDue reports whether daily maintenance should run now.
func (loop *Loop) maintenanceDue(ctx context.Context) (bool, error) {
	return false, nil
}

// maintain runs the daily maintenance steps.
func (loop *Loop) maintain(ctx context.Context) error {
	return nil
}

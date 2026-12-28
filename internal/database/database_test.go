package database_test

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/RabbITCybErSeC/simple-siem/internal/config"
	"github.com/RabbITCybErSeC/simple-siem/internal/database"
	"github.com/RabbITCybErSeC/simple-siem/internal/database/databasetest"
	"gorm.io/gorm"
)

func TestMigrateAppliesOnceConcurrently(t *testing.T) {
	db := databasetest.New(t)
	resetSchema(t, db)
	expectedVersions := embeddedVersions(t)

	versions := make([][]int64, 2)
	errs := make([]error, 2)
	var wait sync.WaitGroup
	for index := range versions {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			versions[index], errs[index] = database.Migrate(context.Background(), db)
		}(index)
	}
	wait.Wait()

	applied := 0
	for index := range versions {
		if errs[index] != nil {
			t.Errorf("Migrate run %d: %v", index, errs[index])
		}
		applied += len(versions[index])
	}
	if applied != len(expectedVersions) {
		t.Errorf("applied %d versions across two runs, want %d: %v", applied, len(expectedVersions), versions)
	}
	for _, version := range expectedVersions {
		if got := countGooseVersion(t, db, version); got != 1 {
			t.Errorf("migration %d recorded %d times, want 1", version, got)
		}
	}
}

func TestMigrateAlreadyApplied(t *testing.T) {
	db := databasetest.New(t)
	versions := embeddedVersions(t)
	for _, version := range versions {
		if got := countGooseVersion(t, db, version); got != 1 {
			t.Fatalf("migration %d recorded %d times after databasetest.New, want 1", version, got)
		}
	}

	applied, err := database.Migrate(context.Background(), db)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(applied) != 0 {
		t.Errorf("Migrate applied %v on an up-to-date database, want none", applied)
	}
	for _, version := range versions {
		if got := countGooseVersion(t, db, version); got != 1 {
			t.Errorf("migration %d recorded %d times after a second run, want 1", version, got)
		}
	}
}

func TestMigrateRefusesNewerSchema(t *testing.T) {
	db := databasetest.New(t)
	versions := embeddedVersions(t)
	latest := versions[len(versions)-1]
	if err := db.Exec("INSERT INTO goose_db_version (version_id, is_applied) VALUES (?, ?)", 9999, true).Error; err != nil {
		t.Fatalf("record newer schema version: %v", err)
	}

	applied, err := database.Migrate(context.Background(), db)
	if err == nil {
		t.Fatal("Migrate accepted a database newer than the embedded migrations")
	}
	for _, version := range []string{"9999", strconv.FormatInt(latest, 10)} {
		if !strings.Contains(err.Error(), version) {
			t.Errorf("Migrate error %q does not name version %s", err, version)
		}
	}
	if len(applied) != 0 {
		t.Errorf("Migrate applied %v while refusing a newer schema", applied)
	}
}

func TestOpenErrorDoesNotLeakPassword(t *testing.T) {
	password := "p@ss%word-4f7c2"
	userInfo := url.UserPassword("test_user", password)
	databaseURL := "postgres://" + userInfo.String() + "@127.0.0.1:1/test?sslmode=disable"

	_, err := database.Open(context.Background(), config.Config{DatabaseURL: databaseURL})
	if err == nil {
		t.Fatal("Open returned no error for an unreachable database")
	}
	for _, secret := range []string{password, userInfo.String(), databaseURL} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("Open error contains %q: %v", secret, err)
		}
	}
}

func TestCheckSchemaRejectsNewerSchema(t *testing.T) {
	db := databasetest.New(t)
	versions := embeddedVersions(t)
	latest := versions[len(versions)-1]
	if err := db.Exec("INSERT INTO goose_db_version (version_id, is_applied) VALUES (?, ?)", 9999, true).Error; err != nil {
		t.Fatalf("record newer schema version: %v", err)
	}

	err := database.CheckSchema(context.Background(), db)
	if err == nil {
		t.Fatal("CheckSchema accepted a database newer than the embedded migrations")
	}
	for _, version := range []string{"9999", strconv.FormatInt(latest, 10)} {
		if !strings.Contains(err.Error(), version) {
			t.Errorf("CheckSchema error %q does not name version %s", err, version)
		}
	}
}

func TestCheckSchemaRejectsPendingMigration(t *testing.T) {
	db := databasetest.New(t)
	resetSchema(t, db)
	versions := embeddedVersions(t)
	latest := versions[len(versions)-1]

	err := database.CheckSchema(context.Background(), db)
	if err == nil {
		t.Fatal("CheckSchema accepted a database with a pending migration")
	}
	for _, version := range []string{"0", strconv.FormatInt(latest, 10)} {
		if !strings.Contains(err.Error(), version) {
			t.Errorf("CheckSchema error %q does not name version %s", err, version)
		}
	}
}

func TestCheckSchemaAllowsCurrentSchema(t *testing.T) {
	db := databasetest.New(t)

	if err := database.CheckSchema(context.Background(), db); err != nil {
		t.Errorf("CheckSchema on a fully migrated database: %v", err)
	}
}

// TestMigrationRunTriggers pins migration 00015: each run table defaults to
// the trigger its history implies, and both CHECKs reject anything else.
func TestMigrationRunTriggers(t *testing.T) {
	db := databasetest.New(t)

	if err := db.Exec(`
		INSERT INTO datasets (name, pipeline_id, retention, allowed_lateness)
		VALUES ('pipeline_00015', 'pipeline-00015', interval '30 days', interval '5 minutes')`).Error; err != nil {
		t.Fatalf("insert dataset: %v", err)
	}

	tests := []struct {
		name           string
		withoutTrigger string
		withOther      string
		want           string
	}{
		{
			name: "pipeline run",
			withoutTrigger: `
				INSERT INTO pipeline_runs (pipeline_id, dataset, status)
				VALUES ('pipeline-00015', 'pipeline_00015', 'OK')
				RETURNING trigger`,
			withOther: `
				INSERT INTO pipeline_runs (pipeline_id, dataset, status, trigger)
				VALUES ('pipeline-00015', 'pipeline_00015', 'OK', 'OTHER')`,
			want: "SCHEDULED",
		},
		{
			name: "detection run",
			withoutTrigger: `
				INSERT INTO detection_runs (detection_id, detection_version, status,
					window_start, window_end, revision, started_at)
				VALUES ('detection_00015', '1.0.0', 'OK', now(), now(), 1, now())
				RETURNING trigger`,
			withOther: `
				INSERT INTO detection_runs (detection_id, detection_version, status,
					window_start, window_end, revision, started_at, trigger)
				VALUES ('detection_00015', '1.0.0', 'OK', now(), now(), 1, now(), 'OTHER')`,
			want: "MANUAL",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var trigger string
			if err := db.Raw(test.withoutTrigger).Scan(&trigger).Error; err != nil {
				t.Fatalf("insert without trigger: %v", err)
			}
			if trigger != test.want {
				t.Errorf("trigger = %q, want %q", trigger, test.want)
			}
			if err := db.Exec(test.withOther).Error; err == nil {
				t.Error("insert of trigger OTHER succeeded, want the CHECK to reject it")
			}
		})
	}
}

// TestMigration16AddsAlertOccurrenceDetectionRunIndex pins migration 00016:
// maintenance deletes detection runs and checks for their occurrences, so that
// foreign-key lookup must not scan alert_occurrences.
func TestMigration16AddsAlertOccurrenceDetectionRunIndex(t *testing.T) {
	db := databasetest.New(t)

	var definition string
	err := db.Raw(`
		SELECT indexdef FROM pg_indexes
		WHERE schemaname = 'public'
		  AND tablename = 'alert_occurrences'
		  AND indexname = 'alert_occurrences_detection_run_idx'`).Scan(&definition).Error
	if err != nil {
		t.Fatalf("read alert_occurrences indexes: %v", err)
	}
	if definition == "" {
		t.Fatal("migration 00016 did not create alert_occurrences_detection_run_idx")
	}
	if !strings.Contains(definition, "(detection_run_id)") {
		t.Errorf("alert_occurrences_detection_run_idx = %s, want (detection_run_id)", definition)
	}
}

// TestMigration17DatasetEventsOCSF pins migration 00017: Up truncates the
// ephemeral cache and replaces the legacy columns with OCSF columns, and Down
// restores the previous shape.
func TestMigration17DatasetEventsOCSF(t *testing.T) {
	db := databasetest.New(t)
	provider, err := database.MigrationProviderForTest(context.Background(), db)
	if err != nil {
		t.Fatalf("MigrationProviderForTest: %v", err)
	}
	columnTypes := func() map[string]string {
		t.Helper()
		var rows []struct {
			Name string
			Type string
		}
		if err := db.Raw(`
			SELECT column_name AS name, data_type AS type
			FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'dataset_events'`).Scan(&rows).Error; err != nil {
			t.Fatalf("read dataset_events columns: %v", err)
		}
		columns := make(map[string]string, len(rows))
		for _, row := range rows {
			columns[row.Name] = row.Type
		}
		return columns
	}

	checkOCSFColumns := func() {
		t.Helper()
		columns := columnTypes()
		want := map[string]string{
			"class_uid": "integer", "activity_id": "integer", "type_uid": "integer",
			"user_name": "text", "dst_host": "text", "src_ip": "text",
		}
		for name, wantType := range want {
			if got := columns[name]; got != wantType {
				t.Errorf("column %s type = %q, want %q", name, got, wantType)
			}
		}
		if _, present := columns["event_type"]; present {
			t.Error("column event_type is still present")
		}
	}
	checkOldColumns := func() {
		t.Helper()
		columns := columnTypes()
		want := map[string]string{
			"event_type": "text", "target_user": "text", "target_host": "text", "principal_ip": "text",
		}
		for name, wantType := range want {
			if got := columns[name]; got != wantType {
				t.Errorf("column %s type = %q, want %q", name, got, wantType)
			}
		}
		for _, name := range []string{"class_uid", "activity_id", "type_uid", "user_name", "dst_host", "src_ip"} {
			if _, present := columns[name]; present {
				t.Errorf("column %s is still present after down", name)
			}
		}
	}

	checkOCSFColumns()
	if _, err := provider.DownTo(context.Background(), 16); err != nil {
		t.Fatalf("DownTo 16: %v", err)
	}
	checkOldColumns()

	if err := db.Exec(`
		INSERT INTO datasets (name, pipeline_id, retention, allowed_lateness)
		VALUES ('legacy_events', 'legacy', interval '30 days', interval '5 minutes')`).Error; err != nil {
		t.Fatalf("insert legacy dataset: %v", err)
	}
	if err := db.Exec(`
		CREATE TABLE legacy_events_partition PARTITION OF dataset_events
		FOR VALUES IN ('legacy_events')`).Error; err != nil {
		t.Fatalf("create legacy partition: %v", err)
	}
	if err := db.Exec(`
		INSERT INTO dataset_events
			(dataset, event_time, source_key_hash, fetcher_instance_id, source_index,
			 document_id, event_type, event, pipeline_run_id)
		VALUES ('legacy_events', now(), decode('00', 'hex'), 'fetcher', 'idx', 'doc-1',
		        'USER_LOGIN', '{}'::jsonb, 'run-1')`).Error; err != nil {
		t.Fatalf("insert legacy event: %v", err)
	}

	if _, err := provider.UpTo(context.Background(), 17); err != nil {
		t.Fatalf("UpTo 17: %v", err)
	}
	checkOCSFColumns()
	var rows int64
	if err := db.Raw("SELECT count(*) FROM dataset_events").Scan(&rows).Error; err != nil {
		t.Fatalf("count dataset_events: %v", err)
	}
	if rows != 0 {
		t.Errorf("dataset_events holds %d rows after migration 00017, want truncated", rows)
	}
}

func TestDatabaseNameResolvesTheLibpqSetting(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		want    string
		wantErr bool
	}{
		{
			name:   "name in the path",
			rawURL: "postgres://user:pass@db.example:5432/decoy_volume?sslmode=disable",
			want:   "decoy_volume",
		},
		{
			name:   "dbname query wins over the path",
			rawURL: "postgres://user:pass@db.example:5432/decoy_volume?sslmode=disable&dbname=simple_siem",
			want:   "simple_siem",
		},
		{
			name:   "keyword DSN",
			rawURL: "host=db.example user=user dbname=simple_siem_e2e",
			want:   "simple_siem_e2e",
		},
		{
			name:    "unparsable URL",
			rawURL:  "postgres://user:pass@[::1",
			wantErr: true,
		},
		{
			name:    "empty URL",
			rawURL:  "  ",
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := database.DatabaseName(test.rawURL)
			if test.wantErr {
				if err == nil {
					t.Fatalf("DatabaseName(%q) = %q, want an error", test.rawURL, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("DatabaseName(%q): %v", test.rawURL, err)
			}
			if got != test.want {
				t.Errorf("DatabaseName(%q) = %q, want %q", test.rawURL, got, test.want)
			}
		})
	}
}

func resetSchema(t *testing.T, db *gorm.DB) {
	t.Helper()
	for _, statement := range []string{"DROP SCHEMA public CASCADE", "CREATE SCHEMA public"} {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

func embeddedVersions(t *testing.T) []int64 {
	t.Helper()
	versions, err := database.EmbeddedMigrationVersionsForTest()
	if err != nil {
		t.Fatalf("read embedded migration versions: %v", err)
	}
	if len(versions) == 0 {
		t.Fatal("embedded migration versions list is empty")
	}
	return versions
}

func countGooseVersion(t *testing.T, db *gorm.DB, version int64) int {
	t.Helper()
	var count int64
	if err := db.Raw("SELECT count(*) FROM goose_db_version WHERE version_id = ? AND is_applied", version).Scan(&count).Error; err != nil {
		t.Fatalf("count goose version %d: %v", version, err)
	}
	return int(count)
}

# Install Simple SIEM with Docker Compose

Simple SIEM is pre-release software and not for production use yet. This guide
starts a local stack from a clean checkout and clean Docker volumes: PostgreSQL,
a single-node Elasticsearch with synthetic demo logs, Simple SIEM, and an
optional Traefik profile. You should reach a signed-in web console in about 15
minutes on a machine with the images available.

The example runs Simple SIEM in development mode with the bundled HTTP
Elasticsearch. For a production-shaped deployment, use HTTPS for
`SIMPLE_SIEM_PUBLIC_URL` and the Elasticsearch fetcher, set
`SIMPLE_SIEM_ENV=production`, and terminate TLS at Traefik.

## Requirements

- Docker Engine or Docker Desktop with Compose v2 (`docker compose version`).
- `git` and `make` for the pre-release local image build.
- Free host port 8080, or set `SIMPLE_SIEM_PORT` in `deploy/.env`.
- Network access to pull the pinned images, and enough memory for
  Elasticsearch's 1 GiB heap (4 GB available to Docker is comfortable).

## Pinned versions

| Component | Pinned image | Notes |
| --- | --- | --- |
| Simple SIEM | `ghcr.io/rabbitcybersec/simple-siem:0.1.0` | Default in Compose; override locally with `SIMPLE_SIEM_IMAGE=simple-siem:dev` before the tag exists. |
| PostgreSQL | `postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5` | Data volume `simple-siem_postgres-data`. |
| Elasticsearch | `docker.elastic.co/elasticsearch/elasticsearch:9.1.0@sha256:47f91984aa1065d745f0a7c827bc912ea1ac439c635854902b65b6ed77f62055` | Single node, security on, HTTP on the private Compose network. |
| Seeder | `golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e` | Tools profile only; runs the repository's `cmd/seed-auth-logs`. |
| Traefik | `traefik:v3.8.3@sha256:1b619d8d1a5b81c0669c88bb131d09e8fbf578f5105e6d4bc516121ef7db0a09` | Optional `traefik` profile. |

The Compose file is [deploy/compose.yaml](deploy/compose.yaml). The app image
builds from the repository `Dockerfile` (Go 1.27.5 and Node 26.13.1 pinned in
its stages).

## Prepare credentials

Run these commands from the repository root. For a published release, skip the
`make image` line and omit the `SIMPLE_SIEM_IMAGE` line below; Compose then
uses the pinned `ghcr.io/rabbitcybersec/simple-siem:0.1.0` image. Before v0.1.0
is tagged (or when testing local changes), build the local candidate and keep
that line so Compose uses it:

```bash
CONTAINER=docker make image
cd deploy
umask 077
{
  printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 16)"
  printf 'ELASTICSEARCH_PASSWORD=%s\n' "$(openssl rand -hex 16)"
  printf 'SIMPLE_SIEM_IMAGE=simple-siem:dev\n'
} > .env
```

`deploy/.env` is git-ignored and must not be committed. The generated hex
passwords are URL-safe because `POSTGRES_PASSWORD` is placed in the database
URL. To use the pinned release image later, remove the `SIMPLE_SIEM_IMAGE`
line from `deploy/.env`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | required | PostgreSQL password; Compose refuses to render without it. |
| `ELASTICSEARCH_PASSWORD` | required | Elasticsearch `elastic` password and the app's fetcher secret; Compose refuses to render without it. |
| `POSTGRES_USER` | `simple_siem` | PostgreSQL user and database owner. |
| `POSTGRES_DB` | `simple_siem` | PostgreSQL database. |
| `SIMPLE_SIEM_IMAGE` | `ghcr.io/rabbitcybersec/simple-siem:0.1.0` | App image; set to `simple-siem:dev` for a local candidate. |
| `SIMPLE_SIEM_ENV` | `development` | `development` allows the bundled HTTP Elasticsearch and HTTP local URL. |
| `SIMPLE_SIEM_PUBLIC_URL` | `http://localhost:8080` | Browser origin used for login and CSRF checks; must match the URL you open. |
| `SIMPLE_SIEM_TRUSTED_PROXIES` | empty | Comma-separated proxy IPs/CIDRs, set to your Traefik network when behind Traefik. |
| `SIMPLE_SIEM_PORT` | `8080` | Host loopback port for the app; if you change it, set `SIMPLE_SIEM_PUBLIC_URL` to the same origin. |
| `SIMPLE_SIEM_HOST` | `localhost` | Host name in the optional Traefik router rule. |
| `TRAEFIK_HTTP_PORT` / `TRAEFIK_HTTPS_PORT` | `8081` / `8443` | Host loopback ports for the optional Traefik profile. |

The admin password is never stored in `.env` or a file in this example; enter
it at the command prompt below.

## Start and seed the demo stack

Keep this shell open: the demo timestamps are derived from `seed_end` so the
manual detection windows below always cover the seeded bursts.

```bash
docker compose up -d --wait postgres elasticsearch

seed_end=$(date -u +%Y-%m-%dT%H:%M:00Z)
case "$(uname -s)" in
  Darwin) window_end() { date -u -j -v-"$1"M -f '%Y-%m-%dT%H:%M:%SZ' "$seed_end" '+%Y-%m-%dT%H:%M:00Z'; } ;;
  *) window_end() { date -u -d "$seed_end - $1 minutes" '+%Y-%m-%dT%H:%M:00Z'; } ;;
esac
linux_window=$(window_end 35)
windows_window=$(window_end 20)

docker compose --profile tools run --rm seeder --end "$seed_end"
```

The seeder writes the existing synthetic auth-log dataset to Elasticsearch and
ends with `total: 261 documents`. It uses the pinned Go image with the
repository mounted read-only; nothing extra is installed on the host.

Check the configuration, apply migrations and fetch the demo logs into the OCSF
`auth_events` dataset:

```bash
docker compose run --rm app config validate --config-dir /config
docker compose run --rm app run auth-events --config-dir /config
```

`config validate` prints `config valid: 1 fetcher instance, 1 pipeline, 1
dataset`. `run` prints one JSON line with `"Status":"OK"`; the first run also
applies the database migrations.

Create the initial admin account. Replace `<your-email>` with your own email
address. At the prompts, type a password of 12 to 128 characters and press
Enter; nothing is shown while you type. The command prints `created admin
<id>`.

```bash
docker compose run --rm app admin create --email '<your-email>'
```

Run the example detection on the two seeded brute-force windows. Each command
prints one JSON result line with `"Status":"OK"` and one newly created alert
(the first run returns `"AlertsCreated":1`); cases are opened from those alerts.

```bash
docker compose run --rm app detect brute-force-then-success --window-end "$linux_window" --config-dir /config
docker compose run --rm app detect brute-force-then-success --window-end "$windows_window" --config-dir /config
```

## Sign in and close a demo case

Start the web console and wait until it reports ready:

```bash
docker compose up -d app
curl -fsS http://127.0.0.1:8080/readyz
```

The response is `{"status":"ready"}`. Open <http://localhost:8080> (or the
`SIMPLE_SIEM_PUBLIC_URL` you configured), sign in with the admin account you
created, and open the case queue. You should see two open cases, one for
`alice` on `web01` and one for `bob` on `dc01`. Open a case
to inspect its OCSF evidence events (user, host, source IP, status, and the
`ocsf` payload), choose **Close case**, select an outcome and closure reason,
write a conclusion, and confirm. The case moves to closed.

The fresh install above takes about 15 minutes on a warm image cache; the first
image pull and build depend on network and CPU speed.

## Manual runs and the background loop

`serve --config-dir /config` runs the interval loop: it schedules the
`auth-events` pipeline every 5 minutes and active detection windows every 5
minutes from the dataset watermark. The seeded bursts are historical relative
to the current window, so the two `detect` commands above run those windows
manually.

Manual commands use the same one-off app container:

```bash
docker compose run --rm app run auth-events --config-dir /config
docker compose run --rm app detect brute-force-then-success --window-end '<RFC3339>' --config-dir /config
docker compose run --rm app config validate --config-dir /config
```

`simple-siem <command> -h` lists flags.

## Elasticsearch hostname and fetcher secrets

The shipped `config/fetchers.yaml` points at `http://192.168.100.1:9200`, the
Apple `container` network gateway used by `make dev` and `make es`. Docker
Compose instead reaches Elasticsearch at `http://elasticsearch:9200`, so the
Compose app mounts [deploy/fetchers.yaml](deploy/fetchers.yaml) over
`/config/fetchers.yaml`. If you change the Elasticsearch service name or use an
external cluster, update that address; outside development Simple SIEM rejects
`http://` fetcher addresses and requires HTTPS.

Fetcher credentials are always secret references, never plaintext YAML:

```yaml
auth:
  username: ${secret:ELASTICSEARCH_USERNAME}
  password: ${secret:ELASTICSEARCH_PASSWORD}
```

The app container gets `ELASTICSEARCH_USERNAME=elastic` and
`ELASTICSEARCH_PASSWORD` from `deploy/.env`. If either is missing, Compose
refuses to render the stack for missing passwords, and a direct app start with
a missing secret or `SIMPLE_SIEM_DATABASE_URL` exits before listening with an
error that names the missing variable and never prints a secret value.

If you change `ELASTICSEARCH_PASSWORD` after Elasticsearch has initialized its
volume, Elasticsearch keeps the old password and returns `401` until you
recreate the volume or reset the password. For a clean reset of this local
stack only:

```bash
docker compose down --volumes
```

`docker compose down` without `--volumes` stops the stack and keeps both data
volumes. Never run `down --volumes` against data you want to keep.

## Optional Traefik

The `traefik` profile terminates TLS in front of the app. It publishes HTTP on
`127.0.0.1:8081` and HTTPS on `127.0.0.1:8443`, redirects HTTP to HTTPS, and
uses Traefik's self-signed default certificate for the local demo. Before
starting it, add these lines to `deploy/.env` so the browser origin matches the
HTTPS URL:

```bash
printf 'SIMPLE_SIEM_PUBLIC_URL=https://localhost:8443\nSIMPLE_SIEM_HOST=localhost\n' >> .env
```

Then start the stack with the profile:

```bash
docker compose --profile traefik up -d --wait
curl -kfsS https://localhost:8443/readyz
```

Open <https://localhost:8443> and accept the local self-signed certificate
warning. For a real deployment, mount your own certificate or configure an ACME
resolver in Traefik, set `SIMPLE_SIEM_PUBLIC_URL` to the real HTTPS origin, set
`SIMPLE_SIEM_ENV=production` with an HTTPS Elasticsearch address, set
`SIMPLE_SIEM_TRUSTED_PROXIES` to Traefik's IP or network CIDR, and publish only
Traefik's 80/443 ports rather than the app port. The Docker socket mount in the
example gives Traefik read access to container metadata; restrict it or use a
file provider in production.

## Backup and restore

All durable application state is in the PostgreSQL database (`postgres-data`
volume). Configuration lives in `config/`, and secrets live in `deploy/.env`;
back those up separately and never put passwords in a database dump. The
`dataset_events` and `dataset_quarantine` table data is a bounded cache that
pipelines refill, so dumps exclude it. `dataset_events` is partitioned into
`dsl_*` and `dsd_*` tables, so its child partitions must be excluded too.
Record the image tag with each backup so you can start the matching image from
it.

Run this from `deploy/`. Each dump gets a new UTC timestamped file, so an
earlier backup is never overwritten; keep a copy outside this host as well.
`pg_dump` takes a consistent snapshot while the stack is running.

```bash
cd deploy
umask 077
backup="backup-$(date -u +%Y%m%dT%H%M%SZ).dump"
docker compose exec -T postgres sh -c \
  'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc \
    --exclude-table-data="dataset_events*" \
    --exclude-table-data="dsl_*" \
    --exclude-table-data="dsd_*" \
    --exclude-table-data=dataset_quarantine' \
  > "$backup"
```

### Restore into an empty database

Stop the app, recreate the database empty, restore the dump, and start the
matching image. Restore only reads the backup file; keep that file unchanged.
Set `backup` to the dump to restore (or reuse the variable from the backup
step):

```bash
cd deploy
backup="backup-<timestamp>.dump"
docker compose stop app
docker compose exec -T postgres sh -c \
  'dropdb -U "$POSTGRES_USER" --force "$POSTGRES_DB" && \
   createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T postgres sh -c \
  'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    --no-owner --exit-on-error' < "$backup"
docker compose up -d app
```

Wait for the restored app to report ready:

```bash
curl -fsS http://127.0.0.1:8080/readyz
```

Sign in with an existing account, open the case queue, and compare it with
what was recorded at backup time: case numbers and IDs, statuses, outcomes, and
alert evidence entries (timeline IDs, source documents, alert links, and event
times) must match. Cached `ocsf` payloads come from the excluded
`dataset_events` table and stay empty until pipelines refetch those events from
the source. A restored database starts with an empty cache, so the next
pipeline runs catch up from the restored fetch watermark; anything older than
`max_catch_up` is recorded as a `FETCH_GAP`, and restored alert evidence
prevents duplicate alerts.

For a restore drill, record the case list and one case's evidence before taking
the backup, restore an isolated copy of the stack from the backup, start the
matching image, sign in, and compare. The restore only reads the backup, so the
backup remains available afterwards.

### Point-in-time recovery

`pg_dump` restores to the dump time. For a recovery point between dumps, enable
PostgreSQL WAL archiving outside the data volume: set `archive_mode = on` and
an `archive_command` that stores each WAL file (`%p`) durably as `%f` and
returns 0 only after storing it; take a base backup with `pg_basebackup`; and
restore the base backup plus archived WAL into a fresh data volume with
`restore_command` and `recovery_target_time`. For example, mount durable
storage at `/archive` and set
`archive_command = 'test ! -f /archive/%f && cp %p /archive/%f'`, or use a
backup tool such as `pgBackRest` or `wal-g`. The Compose example does not
configure WAL archiving; treat it as deployment-specific setup and test its
restore path too.

## Upgrades and rollback

Migrations are forward-only goose files embedded in the image; the app never
runs down migrations. Rolling back means restoring the matching pre-upgrade
backup and running the previous image. `serve` applies pending migrations at
startup under an advisory lock, or run them separately with
`docker compose run --rm app migrate`. An image refuses to start against a
schema newer than its newest embedded migration.

Read the release's upgrade notes in `CHANGELOG.md`, then:

1. Take a fresh backup with the timestamped command above and keep it until the
   new version is verified. Never overwrite the only backup.
2. Update the pinned image tag in `deploy/.env` (`SIMPLE_SIEM_IMAGE`) or
   `deploy/compose.yaml`, then restart the app:

   ```bash
   cd deploy
   docker compose stop app
   docker compose up -d app
   curl -fsS http://127.0.0.1:8080/readyz
   ```

   Check `docker compose logs app` if it does not become ready, then sign in
   and verify cases and evidence.

Data retention in v0.1: migration `00017` converts `dataset_events` to OCSF. It
truncates `dataset_events` and its day partitions (the bounded event cache) and
replaces the legacy event columns with OCSF columns. Cases, alerts, alert
evidence, audit events, users, datasets and watermarks, pipeline and detection
runs, and configuration are kept. The dump command above omits
`dataset_events` and `dataset_quarantine` data even before this migration.
Migration `00017` contains a `Down` step, but it cannot recover truncated rows
and the app never runs it; do not rely on a reverse migration.

To recover from a failed upgrade:

1. Keep the pre-upgrade backup untouched; the restore steps only read it.
2. Stop the app with `docker compose stop app`.
3. Recreate the database empty and restore the pre-upgrade backup using the
   restore commands above.
4. Set `SIMPLE_SIEM_IMAGE` (or the Compose tag) back to the previous image.
5. Run `docker compose up -d app`, check `/readyz`, sign in, and verify that
   cases and evidence match the pre-upgrade backup.

## Operational constraints

- **Stop grace.** The app sets `stop_grace_period: 90s`. Use at least 70s for
  `stop_grace_period` or Kubernetes `terminationGracePeriodSeconds`: after the
  default 30s `SIMPLE_SIEM_SHUTDOWN_TIMEOUT`, an in-flight detection
  transaction can still take up to twice its run bound (about 70s for the
  example) before the process exits. Docker's default 10s and Kubernetes'
  default 30s would kill it early; the data stays safe, but the graceful path
  is skipped.
- **PgBouncer and session pooling.** If you put PgBouncer in front of
  PostgreSQL, use `pool_mode = session`. Simple SIEM's scheduler holds a
  session-level advisory lock on a dedicated connection, and migrations use
  session locks; transaction or statement pooling can move queries to another
  backend connection and is unsupported until a later release replaces the
  session lock with leases and fencing.

## Troubleshooting

- **Login rejected or redirected as cross-site:** `SIMPLE_SIEM_PUBLIC_URL` must
  be the exact origin you open in the browser, including the Traefik port when
  using that profile.
- **`401` from Elasticsearch:** `ELASTICSEARCH_PASSWORD` no longer matches the
  password stored in the Elasticsearch volume; use a fresh volume for this
  disposable demo or reset the password inside Elasticsearch.
- **Port already in use:** set `SIMPLE_SIEM_PORT` (or `TRAEFIK_HTTP_PORT` and
  `TRAEFIK_HTTPS_PORT`) in `deploy/.env`.
- **Container exits immediately:** run `docker compose logs app` and check that
  `deploy/.env` has both passwords and that `deploy/fetchers.yaml` is mounted.

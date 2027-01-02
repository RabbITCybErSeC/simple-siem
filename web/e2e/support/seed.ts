import { execFile } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type {
  CaseSeverity,
  CaseStatus,
} from "../../src/features/cases/types.ts";

// Design D3's purpose table: one source for the expected counts.
export const SEED_PURPOSE_COUNTS = {
  queue: 120,
  unassigned: 12,
  inProgress: 8,
  markup: 1,
  manyEvidence: 1,
  expiredEvidence: 1,
  assign: 3,
  startWork: 2,
  conflict: 2,
  dialogs: 2,
  closeKeyboard: 2,
  closeConflict: 2,
  closeStateConflict: 2,
  closeFault: 2,
  bulkClose: 4,
  closed: 10,
} as const;

export type SeedPurpose = keyof typeof SEED_PURPOSE_COUNTS;

export const SEED_PURPOSES = Object.keys(
  SEED_PURPOSE_COUNTS,
) as SeedPurpose[];

export const SEED_PARTS = ["unassigned", "rotated", "alice"] as const;

export type SeedPart = (typeof SEED_PARTS)[number];

export interface SeededCase {
  number: number;
  id: string;
  assigneeId: string | null;
  severity: CaseSeverity;
  title: string;
  status: CaseStatus;
  lastEventAt: string;
}

export interface SeedPurposeManifest {
  /** Where the setup moves the purpose's cases; the seed creates them OPEN. */
  targetStatus: CaseStatus;
  cases: SeededCase[];
}

export interface SeedUserIds {
  alice: { id: string };
  bob: { id: string };
}

// Each corpus part prints only the purposes it created; the setup merges the
// pieces and writes the final manifest below.
export interface SeedPartManifest {
  part: SeedPart;
  seed: number;
  startedAt: string;
  purposes: Partial<Record<SeedPurpose, SeedPurposeManifest>>;
}

// The setup writes the merged manifest plus the user ids here; the file is
// git-ignored and recreated per run.
export interface SeedManifest {
  seed: number;
  startedAt: string;
  purposes: Record<SeedPurpose, SeedPurposeManifest>;
  users: SeedUserIds;
}

const SEED_MANIFEST_URL = new URL(
  "../../test-results/.seed.json",
  import.meta.url,
);
const SEED_RESULTS_URL = new URL("../../test-results/", import.meta.url);
const SEED_COMMAND = fileURLToPath(
  new URL("../../../bin/seed-e2e", import.meta.url),
);

let cachedManifest: SeedManifest | undefined;

export function seedCases(purpose: SeedPurpose): SeededCase[] {
  const cases = loadManifest().purposes[purpose]?.cases;
  if (cases === undefined || cases.length === 0) {
    throw new Error(`seed manifest has no cases for purpose ${purpose}`);
  }
  return cases;
}

export function seedStartedAt(): Date {
  const { startedAt } = loadManifest();
  const date = new Date(startedAt);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`seed manifest has an invalid startedAt: ${startedAt}`);
  }
  return date;
}

export function seedUsers(): SeedUserIds {
  return loadManifest().users;
}

export function writeSeedManifest(manifest: SeedManifest): void {
  mkdirSync(SEED_RESULTS_URL, { recursive: true });
  writeFileSync(SEED_MANIFEST_URL, `${JSON.stringify(manifest, null, 2)}\n`);
  cachedManifest = manifest;
}

export async function seedPart(
  part: SeedPart,
  seed: number,
  startedAt: Date,
): Promise<SeedPartManifest> {
  const stdout = await runSeedCommand([
    "corpus",
    "--part",
    part,
    "--seed",
    String(seed),
    "--now",
    startedAt.toISOString(),
  ]);
  const manifest = JSON.parse(stdout) as SeedPartManifest;
  if (manifest.part !== part) {
    throw new Error(
      `seed-e2e corpus --part ${part} printed part ${manifest.part}`,
    );
  }
  if (manifest.seed !== seed) {
    throw new Error(
      `seed-e2e corpus --part ${part} printed seed ${manifest.seed}, want ${seed}`,
    );
  }
  if (new Date(manifest.startedAt).getTime() !== startedAt.getTime()) {
    throw new Error(
      `seed-e2e corpus --part ${part} printed startedAt ${manifest.startedAt}, want ${startedAt.toISOString()}`,
    );
  }
  return manifest;
}

export interface LoginMatchResult {
  number: number;
  id: string;
  runId: string;
  windowEnd: string;
}

export async function seedLoginMatch(now: string): Promise<LoginMatchResult> {
  const stdout = await runSeedCommand(["login-match", "--now", now]);
  const result = JSON.parse(stdout) as Partial<LoginMatchResult>;
  if (
    typeof result.number !== "number" ||
    typeof result.id !== "string" ||
    typeof result.runId !== "string" ||
    typeof result.windowEnd !== "string"
  ) {
    throw new Error(
      `seed-e2e login-match printed an invalid result: ${stdout.trim()}`,
    );
  }
  return result as LoginMatchResult;
}

export async function setDetectionState(
  state: "failed" | "disabled",
): Promise<void> {
  await runSeedCommand(["detection-state", "--state", state]);
}

export async function seedDetectionHistory(count: number): Promise<void> {
  await runSeedCommand(["detection-history", "--count", String(count)]);
}

export async function rewindDetection(minutes = 10): Promise<void> {
  await runSeedCommand(["detection-rewind", "--minutes", String(minutes)]);
}

export const SCOPE_FIXTURE_PASSWORD = "scope fixture password";

export interface ScopeFixtureCase {
  id: string;
  number: number;
}

export interface ScopeFixture {
  cases: Record<
    "identity" | "hr" | "mixed" | "unclassified" | "historical",
    ScopeFixtureCase
  >;
  users: Record<"identity" | "analyst" | "both" | "auditor", string>;
}

export async function setupScopeFixture(): Promise<ScopeFixture> {
  const stdout = await runSeedCommand([
    "scope-fixture",
    "--action",
    "setup",
  ]);
  return JSON.parse(stdout) as ScopeFixture;
}

export async function controlScopeFixture(
  action: "activate" | "preview" | "revoke" | "restore",
): Promise<void> {
  await runSeedCommand(["scope-fixture", "--action", action]);
}

export async function addCase(
  title: string,
  severity: CaseSeverity,
): Promise<{ number: number; id: string }> {
  const stdout = await runSeedCommand([
    "add",
    "--title",
    title,
    "--severity",
    severity,
  ]);
  const added = JSON.parse(stdout) as { number?: unknown; id?: unknown };
  if (typeof added.number !== "number" || typeof added.id !== "string") {
    throw new Error(`seed-e2e add printed an invalid result: ${stdout.trim()}`);
  }
  return { number: added.number, id: added.id };
}

function loadManifest(): SeedManifest {
  cachedManifest ??= JSON.parse(
    readFileSync(SEED_MANIFEST_URL, "utf8"),
  ) as SeedManifest;
  return cachedManifest;
}

// The environment is inherited, so SIMPLE_SIEM_DATABASE_URL and
// SIMPLE_SIEM_PUBLIC_URL come from make e2e.
function runSeedCommand(args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(SEED_COMMAND, args, (error, stdout, stderr) => {
      if (error) {
        const reason = stderr.trim() || error.message;
        reject(new Error(`seed-e2e ${args[0]} failed: ${reason}`));
        return;
      }
      resolve(stdout);
    });
  });
}

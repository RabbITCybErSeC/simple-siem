import { expect, test as setup } from "@playwright/test";
import type { APIRequestContext } from "@playwright/test";
import type { User } from "../../src/api/types.ts";
import type { CaseDetail } from "../../src/features/cases/detail/types.ts";
import { API_PREFIX } from "./routes.ts";
import {
  seedPart,
  SEED_PURPOSE_COUNTS,
  SEED_PURPOSES,
  writeSeedManifest,
} from "./seed.ts";
import type {
  SeededCase,
  SeedPart,
  SeedPartManifest,
  SeedPurpose,
  SeedPurposeManifest,
  SeedUserIds,
} from "./seed.ts";
import { APP_ORIGIN, BROWSER_HEADERS, signIn, TEST_USERS } from "./test.ts";

const SEED = 1;

type TestUser = (typeof TEST_USERS)[keyof typeof TEST_USERS];

interface PasswordResetToken {
  resetToken: string;
}

async function createAnalyst(
  request: APIRequestContext,
  user: TestUser,
): Promise<string> {
  const created = await request.post(`${API_PREFIX}/users`, {
    headers: BROWSER_HEADERS,
    data: {
      email: user.email,
      displayName: user.displayName,
      roles: ["ANALYST"],
    },
  });
  expect(created.status(), `create ${user.email}`).toBe(201);
  const analyst = (await created.json()) as User;
  expect(analyst.id).not.toBe("");

  const reset = await request.post(
    `${API_PREFIX}/users/${analyst.id}/password-reset`,
    { headers: BROWSER_HEADERS },
  );
  expect(reset.status(), `create reset token for ${user.email}`).toBe(201);
  const { resetToken } = (await reset.json()) as PasswordResetToken;

  const used = await request.post(`${API_PREFIX}/auth/password-reset`, {
    headers: BROWSER_HEADERS,
    data: { token: resetToken, password: user.password },
  });
  expect(used.status(), `use reset token for ${user.email}`).toBe(204);
  return analyst.id;
}

async function setOnCall(
  request: APIRequestContext,
  userId: string,
  onCall: boolean,
): Promise<void> {
  const response = await request.put(
    `${API_PREFIX}/users/${userId}/on-call`,
    {
      headers: BROWSER_HEADERS,
      data: { onCall },
    },
  );
  expect(response.status(), `set on-call ${onCall} on ${userId}`).toBe(200);
  const user = (await response.json()) as User;
  expect(user.onCall, `on-call for ${userId}`).toBe(onCall);
}

function mergePurposes(
  pieces: SeedPartManifest[],
): Record<SeedPurpose, SeedPurposeManifest> {
  const merged = new Map<SeedPurpose, SeedPurposeManifest>();
  for (const piece of pieces) {
    for (const purpose of SEED_PURPOSES) {
      const entry = piece.purposes[purpose];
      if (entry === undefined) {
        continue;
      }
      expect(merged.has(purpose), `purpose ${purpose} is seeded once`).toBe(
        false,
      );
      merged.set(purpose, entry);
    }
  }
  return Object.fromEntries(merged) as Record<
    SeedPurpose,
    SeedPurposeManifest
  >;
}

function validateFirstAssignees(
  pieces: SeedPartManifest[],
  users: SeedUserIds,
): void {
  for (const piece of pieces) {
    const assigneeIds = Object.values(piece.purposes).flatMap((purpose) =>
      purpose.cases.map((seededCase) => seededCase.assigneeId),
    );
    if (piece.part === "unassigned") {
      expect(
        assigneeIds.every((assigneeId) => assigneeId === null),
        "the unassigned part has no assignees",
      ).toBe(true);
      continue;
    }
    if (piece.part === "rotated") {
      expect(
        [...new Set(assigneeIds)].sort(),
        "the rotated part assigns Alice and Bob",
      ).toEqual([users.alice.id, users.bob.id].sort());
      continue;
    }
    expect(
      [...new Set(assigneeIds)],
      "the alice part is all Alice",
    ).toEqual([users.alice.id]);
  }
}

async function readCase(
  request: APIRequestContext,
  seededCase: SeededCase,
): Promise<CaseDetail> {
  const response = await request.get(
    `${API_PREFIX}/cases/${seededCase.id}`,
    { headers: BROWSER_HEADERS },
  );
  expect(response.status(), `read case ${seededCase.number}`).toBe(200);
  return (await response.json()) as CaseDetail;
}

async function startWork(
  request: APIRequestContext,
  seededCase: SeededCase,
  aliceId: string,
): Promise<void> {
  const before = await readCase(request, seededCase);
  expect(before.assignee?.id, `case ${seededCase.number} starts with Alice`).toBe(
    aliceId,
  );
  expect(before.status, `case ${seededCase.number} starts open`).toBe("OPEN");

  const started = await request.patch(
    `${API_PREFIX}/cases/${seededCase.id}`,
    {
      headers: BROWSER_HEADERS,
      data: { assigneeId: aliceId, version: before.version },
    },
  );
  expect(started.status(), `start work on case ${seededCase.number}`).toBe(200);
  const after = (await started.json()) as CaseDetail;
  expect(
    after.assignee?.id,
    `case ${seededCase.number} stays with Alice`,
  ).toBe(aliceId);
  expect(after.status, `case ${seededCase.number} is in progress`).toBe(
    "IN_PROGRESS",
  );
  seededCase.status = after.status;
}

async function closeCase(
  request: APIRequestContext,
  seededCase: SeededCase,
): Promise<void> {
  const before = await readCase(request, seededCase);
  expect(before.status, `case ${seededCase.number} is open before close`).toBe(
    "OPEN",
  );

  const closed = await request.post(
    `${API_PREFIX}/cases/${seededCase.id}/close`,
    {
      headers: BROWSER_HEADERS,
      data: {
        outcome: "ACCEPTED",
        closureReason: "AUTHORIZED_ACTIVITY",
        conclusion: "Closed by the e2e setup.",
        version: before.version,
      },
    },
  );
  expect(closed.status(), `close case ${seededCase.number}`).toBe(200);
  const after = (await closed.json()) as CaseDetail;
  expect(after.status, `case ${seededCase.number} is closed`).toBe("CLOSED");
  seededCase.status = after.status;
}

setup("creates the analysts and seeds the corpus through the real API", async ({
  request,
  playwright,
}) => {
  await signIn(request, "admin");

  const [aliceId, bobId] = await Promise.all([
    createAnalyst(request, TEST_USERS.analyst),
    createAnalyst(request, TEST_USERS.responder),
  ]);
  const users: SeedUserIds = { alice: { id: aliceId }, bob: { id: bobId } };

  const startedAt = new Date(Math.floor(Date.now() / 1000) * 1000);
  const pieces: SeedPartManifest[] = [];
  const onCallByPart: [SeedPart, string[]][] = [
    ["unassigned", []],
    ["rotated", [aliceId, bobId]],
    ["alice", [aliceId]],
  ];
  for (const [part, onCallIds] of onCallByPart) {
    await Promise.all(
      [aliceId, bobId].map((userId) =>
        setOnCall(request, userId, onCallIds.includes(userId)),
      ),
    );
    pieces.push(await seedPart(part, SEED, startedAt));
  }
  await Promise.all([
    setOnCall(request, aliceId, true),
    setOnCall(request, bobId, true),
  ]);

  const purposes = mergePurposes(pieces);
  for (const purpose of SEED_PURPOSES) {
    expect(purposes[purpose]?.cases ?? [], `seeded ${purpose} cases`).toHaveLength(
      SEED_PURPOSE_COUNTS[purpose],
    );
  }
  validateFirstAssignees(pieces, users);

  const aliceRequest = await playwright.request.newContext({
    baseURL: APP_ORIGIN,
  });
  try {
    await signIn(aliceRequest, "analyst");
    const toStart = purposes.inProgress.cases.filter(
      (seededCase) => seededCase.status !== purposes.inProgress.targetStatus,
    );
    await Promise.all(
      toStart.map((seededCase) => startWork(aliceRequest, seededCase, aliceId)),
    );
    const toClose = purposes.closed.cases.filter(
      (seededCase) => seededCase.status !== purposes.closed.targetStatus,
    );
    await Promise.all(
      toClose.map((seededCase) => closeCase(aliceRequest, seededCase)),
    );
  } finally {
    await aliceRequest.dispose();
  }

  writeSeedManifest({
    seed: SEED,
    startedAt: startedAt.toISOString(),
    purposes,
    users,
  });
});

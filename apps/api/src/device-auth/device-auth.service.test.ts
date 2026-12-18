import { afterEach, describe, expect, it, spyOn } from "bun:test";

import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  NotFoundException,
} from "@nestjs/common";

import { ApiKeysService } from "../api-keys/api-keys.service.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import type { RedisApiKeyCache } from "../auth/redis-api-key.cache.js";
import { createTestDatabaseService } from "../database/test-bun-sql.js";
import { PersonalTokensService } from "../personal-tokens/personal-tokens.service.js";
import type { RedisService } from "../redis/redis.service.js";
import { DeviceAuthController } from "./device-auth.controller.js";
import { DeviceAuthService, normalizeUserCode } from "./device-auth.service.js";

const ORG_ID = "22222222-2222-4222-8222-222222222222";
const USER_ID = "11111111-1111-4111-8111-111111111111";

const OWNER_AUTH: VerifiedUserAuth = {
  userId: USER_ID,
  email: "owner@example.com",
  organizationId: ORG_ID,
  role: "owner",
};

const ADMIN_AUTH: VerifiedUserAuth = {
  userId: USER_ID,
  email: "admin@example.com",
  organizationId: ORG_ID,
  role: "admin",
};

const MEMBER_AUTH: VerifiedUserAuth = {
  userId: USER_ID,
  email: "member@example.com",
  organizationId: ORG_ID,
  role: "member",
};

function createApiKeysServiceHarness() {
  let counter = 0;
  const createdNames: string[] = [];

  const database = createTestDatabaseService((text, values) => {
    if (text.startsWith("insert into ")) {
      counter += 1;
      const id = `00000000-0000-4000-8000-${String(counter).padStart(12, "0")}`;
      const orgId = String(values[0]);
      const name = String(values[1]);
      const keyPrefix = String(values[2]);
      const createdBy = typeof values[4] === "string" ? values[4] : null;
      createdNames.push(name);
      return [
        [
          id,
          orgId,
          name,
          keyPrefix,
          null,
          null,
          createdBy,
          new Date(Date.UTC(2026, 11, 4, 0, 0, counter)),
        ],
      ];
    }
    return [];
  });
  const cache = {
    markRevoked: () => Promise.resolve(),
  } as unknown as RedisApiKeyCache;

  const apiKeysService = new ApiKeysService(database, cache);
  return { apiKeysService, createdNames };
}

function createPersonalTokensHarness() {
  const inserted: { userId: string; organizationId: string; name: string; scope: string }[] = [];
  const database = createTestDatabaseService((text, values) => {
    if (!text.startsWith('insert into "personal_access_tokens"')) {
      return [];
    }
    // values: user_id, organization_id, name, scope, token_prefix, token_hash, expires_at
    inserted.push({
      userId: String(values[0]),
      organizationId: String(values[1]),
      name: String(values[2]),
      scope: String(values[3]),
    });
    const id = `00000000-0000-4000-9000-${String(inserted.length).padStart(12, "0")}`;
    return [
      [
        id,
        values[0],
        values[1],
        values[2],
        values[3],
        values[4],
        null,
        values[6],
        null,
        new Date(),
      ],
    ];
  });
  return { service: new PersonalTokensService(database), inserted };
}

class FakeRedisService {
  readonly store = new Map<string, { value: unknown; ttlSeconds: number }>();
  readonly deletedKeys: string[] = [];

  constructor(private readonly configured: boolean) {}

  isConfigured(): boolean {
    return this.configured;
  }

  getJson<T>(key: string): Promise<T | null> {
    const entry = this.store.get(key);
    return Promise.resolve(entry ? (entry.value as T) : null);
  }

  setJson(key: string, value: unknown, ttlSeconds: number): Promise<void> {
    this.store.set(key, { value, ttlSeconds });
    return Promise.resolve();
  }

  setNxEx(key: string, value: string, ttlSeconds: number): Promise<boolean> {
    if (this.store.has(key)) {
      return Promise.resolve(false);
    }
    this.store.set(key, { value, ttlSeconds });
    return Promise.resolve(true);
  }

  del(key: string): Promise<void> {
    this.deletedKeys.push(key);
    this.store.delete(key);
    return Promise.resolve();
  }
}

describe.serial("DeviceAuthService & DeviceAuthController", () => {
  let nowSpy: { mockRestore: () => void } | null = null;
  const originalDashboardUrl = process.env.DASHBOARD_URL;

  afterEach(() => {
    nowSpy?.mockRestore();
    nowSpy = null;
    if (originalDashboardUrl === undefined) {
      delete process.env.DASHBOARD_URL;
    } else {
      process.env.DASHBOARD_URL = originalDashboardUrl;
    }
  });

  it("completes the full start -> status -> approve -> one-time poll flow using in-memory fallback", async () => {
    process.env.DASHBOARD_URL = "https://console.cyberledger.test///";
    const redis = new FakeRedisService(false);
    const { apiKeysService, createdNames } = createApiKeysServiceHarness();
    const service = new DeviceAuthService(
      redis as unknown as RedisService,
      apiKeysService,
      createPersonalTokensHarness().service,
    );
    const controller = new DeviceAuthController(service);

    const started = await controller.start({
      hostname: "  web-prod-01  ",
      os_info: "Ubuntu 24.04 LTS",
    });

    expect(started.device_code).toMatch(/^[0-9a-f]{64}$/);
    expect(started.user_code).toMatch(
      /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$/,
    );
    expect(started.verification_uri).toBe("https://console.cyberledger.test/pair");
    expect(started.verification_uri_complete).toBe(
      `https://console.cyberledger.test/pair?code=${started.user_code}`,
    );
    expect(started.expires_in).toBe(600);
    expect(started.interval).toBe(3);

    const pendingPoll = await controller.poll({ device_code: started.device_code });
    expect(pendingPoll).toEqual({ status: "pending", interval: 3 });

    const messyCode = `  ${started.user_code.replace("-", " ").toLowerCase()}  `;
    const status = await controller.getStatus(messyCode);
    expect(status.status).toBe("pending");
    expect(status.client).toBe("agent");
    expect(status.userCode).toBe(started.user_code);
    expect(status.hostname).toBe("web-prod-01");
    expect(status.osInfo).toBe("Ubuntu 24.04 LTS");
    expect("deviceCode" in status).toBe(false);
    expect("apiKey" in status).toBe(false);

    const approved = await controller.approve(OWNER_AUTH, messyCode);
    expect(approved.status).toBe("approved");
    expect(approved.client).toBe("agent");
    expect(approved.userCode).toBe(started.user_code);
    expect(approved.hostname).toBe("web-prod-01");
    expect(approved.organizationId).toBe(ORG_ID);
    expect(approved.client === "agent" ? approved.apiKeyId : null).toBeTruthy();
    expect(createdNames).toEqual(["web-prod-01-agent"]);

    const approvedStatus = await controller.getStatus(started.user_code);
    expect(approvedStatus.status).toBe("approved");
    expect("deviceCode" in approvedStatus).toBe(false);
    expect("apiKey" in approvedStatus).toBe(false);

    const delivered = await controller.poll({ device_code: started.device_code });
    expect(delivered.status).toBe("approved");
    expect("api_key" in delivered).toBe(true);
    if (delivered.status === "approved" && "api_key" in delivered) {
      expect(delivered.api_key).toMatch(/^cl_live_[0-9a-f]{64}$/);
      expect(Object.keys(delivered).sort()).toEqual(
        ["api_key", "api_key_id", "hostname", "organization_id", "status"].sort(),
      );
      expect(delivered.api_key_id).toBe(approved.client === "agent" ? approved.apiKeyId : "");
      expect(delivered.organization_id).toBe(ORG_ID);
      expect(delivered.hostname).toBe("web-prod-01");
    }

    // One-time delivery: subsequent poll is expired and status is 404.
    const secondPoll = await controller.poll({ device_code: started.device_code });
    expect(secondPoll).toEqual({ status: "expired" });
    await expect(controller.getStatus(started.user_code)).rejects.toBeInstanceOf(NotFoundException);
  });

  it("stores and cleans up pairing records in Redis when configured", async () => {
    delete process.env.DASHBOARD_URL;
    const redis = new FakeRedisService(true);
    const { apiKeysService } = createApiKeysServiceHarness();
    const service = new DeviceAuthService(
      redis as unknown as RedisService,
      apiKeysService,
      createPersonalTokensHarness().service,
    );
    const controller = new DeviceAuthController(service);

    const started = await controller.start({ hostname: "edge-01" });
    expect(started.verification_uri).toBe("https://app.cyberledger.dev/pair");

    const codeRedisKey = `device_pair:code:${started.device_code}`;
    const userRedisKey = `device_pair:user:${started.user_code}`;

    expect(redis.store.get(codeRedisKey)?.ttlSeconds).toBe(600);
    expect(redis.store.get(userRedisKey)?.ttlSeconds).toBe(600);
    expect(redis.store.get(userRedisKey)?.value).toEqual({ deviceCode: started.device_code });

    await controller.approve(ADMIN_AUTH, started.user_code);
    expect(redis.store.get(codeRedisKey)?.ttlSeconds).toBeGreaterThanOrEqual(60);
    expect(redis.store.get(userRedisKey)?.ttlSeconds).toBeGreaterThanOrEqual(60);

    const polled = await controller.poll({ device_code: started.device_code });
    expect(polled.status).toBe("approved");
    expect(redis.deletedKeys).toContain(codeRedisKey);
    expect(redis.deletedKeys).toContain(userRedisKey);
    // Only the decision claim remains, and it expires on its own.
    expect([...redis.store.keys()]).toEqual([`device_pair:claim:${started.device_code}`]);
  });

  it("supports deny flow and deletes both keys after poll observes denial", async () => {
    const redis = new FakeRedisService(true);
    const { apiKeysService } = createApiKeysServiceHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(
        redis as unknown as RedisService,
        apiKeysService,
        createPersonalTokensHarness().service,
      ),
    );

    const started = await controller.start({ hostname: "rogue-host" });
    const denied = await controller.deny(OWNER_AUTH, started.user_code);
    expect(denied).toEqual({
      status: "denied",
      userCode: started.user_code,
      hostname: "rogue-host",
    });

    const firstPoll = await controller.poll({ device_code: started.device_code });
    expect(firstPoll).toEqual({ status: "denied" });

    const secondPoll = await controller.poll({ device_code: started.device_code });
    expect(secondPoll).toEqual({ status: "expired" });
    expect([...redis.store.keys()]).toEqual([`device_pair:claim:${started.device_code}`]);
  });

  it("enforces owner/admin RBAC on approve and deny", async () => {
    const redis = new FakeRedisService(false);
    const { apiKeysService, createdNames } = createApiKeysServiceHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(
        redis as unknown as RedisService,
        apiKeysService,
        createPersonalTokensHarness().service,
      ),
    );

    const started = await controller.start({ hostname: "db-node-01" });

    await expect(controller.approve(MEMBER_AUTH, started.user_code)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(controller.deny(MEMBER_AUTH, started.user_code)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    expect(createdNames).toEqual([]);

    // Record remains pending after rejected member attempts.
    const status = await controller.getStatus(started.user_code);
    expect(status.status).toBe("pending");
  });

  it("returns 409 Conflict when approving or denying an already-resolved code", async () => {
    const redis = new FakeRedisService(false);
    const { apiKeysService } = createApiKeysServiceHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(
        redis as unknown as RedisService,
        apiKeysService,
        createPersonalTokensHarness().service,
      ),
    );

    const startedA = await controller.start({ hostname: "host-a" });
    await controller.approve(OWNER_AUTH, startedA.user_code);
    await expect(controller.approve(OWNER_AUTH, startedA.user_code)).rejects.toBeInstanceOf(
      ConflictException,
    );
    await expect(controller.deny(OWNER_AUTH, startedA.user_code)).rejects.toBeInstanceOf(
      ConflictException,
    );

    const startedB = await controller.start({ hostname: "host-b" });
    await controller.deny(ADMIN_AUTH, startedB.user_code);
    await expect(controller.deny(ADMIN_AUTH, startedB.user_code)).rejects.toBeInstanceOf(
      ConflictException,
    );
    await expect(controller.approve(ADMIN_AUTH, startedB.user_code)).rejects.toBeInstanceOf(
      ConflictException,
    );
  });

  for (const configured of [true, false]) {
    it(`mints one credential when two approvals race for the same code (redis configured: ${configured})`, async () => {
      const redis = new FakeRedisService(configured);
      const { apiKeysService, createdNames } = createApiKeysServiceHarness();
      const controller = new DeviceAuthController(
        new DeviceAuthService(
          redis as unknown as RedisService,
          apiKeysService,
          createPersonalTokensHarness().service,
        ),
      );

      const started = await controller.start({ hostname: "double-click-host" });
      const results = await Promise.allSettled([
        controller.approve(OWNER_AUTH, started.user_code),
        controller.approve(ADMIN_AUTH, started.user_code),
      ]);

      const approvals = results.filter((result) => result.status === "fulfilled");
      const rejections = results.filter((result) => result.status === "rejected");
      expect(approvals).toHaveLength(1);
      expect(rejections).toHaveLength(1);
      expect(rejections[0]?.reason).toBeInstanceOf(ConflictException);
      expect(createdNames).toEqual(["double-click-host-agent"]);

      // The agent receives the key the winning approval minted, not an orphan.
      const winner = approvals[0]?.value;
      expect(await controller.poll({ device_code: started.device_code })).toMatchObject({
        status: "approved",
        api_key_id: winner?.client === "agent" ? winner.apiKeyId : "no agent approval",
      });
    });
  }

  for (const configured of [true, false]) {
    it(`releases the claim when minting fails so the code can be approved again (redis configured: ${configured})`, async () => {
      const redis = new FakeRedisService(configured);
      const { apiKeysService, createdNames } = createApiKeysServiceHarness();
      const controller = new DeviceAuthController(
        new DeviceAuthService(
          redis as unknown as RedisService,
          apiKeysService,
          createPersonalTokensHarness().service,
        ),
      );
      const createSpy = spyOn(apiKeysService, "create").mockRejectedValueOnce(
        new Error("database unavailable"),
      );

      const started = await controller.start({ hostname: "retry-host" });
      await expect(controller.approve(OWNER_AUTH, started.user_code)).rejects.toThrow(
        "database unavailable",
      );
      expect((await controller.approve(OWNER_AUTH, started.user_code)).status).toBe("approved");
      expect(createdNames).toEqual(["retry-host-agent"]);
      createSpy.mockRestore();
    });
  }

  it("lets exactly one of a racing approve and deny decide the code", async () => {
    const redis = new FakeRedisService(true);
    const { apiKeysService, createdNames } = createApiKeysServiceHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(
        redis as unknown as RedisService,
        apiKeysService,
        createPersonalTokensHarness().service,
      ),
    );

    const started = await controller.start({ hostname: "contested-host" });
    const [approved, denied] = await Promise.allSettled([
      controller.approve(OWNER_AUTH, started.user_code),
      controller.deny(ADMIN_AUTH, started.user_code),
    ]);

    expect(approved?.status).toBe("fulfilled");
    expect(denied?.status === "rejected" ? denied.reason : null).toBeInstanceOf(ConflictException);
    expect(createdNames).toEqual(["contested-host-agent"]);
    expect((await controller.poll({ device_code: started.device_code })).status).toBe("approved");
  });

  it("expires pending records after 600s and keeps resolved records alive for at least 60s", async () => {
    const baseTime = Date.UTC(2026, 11, 4, 0, 0, 0);
    let currentTime = baseTime;
    nowSpy = spyOn(Date, "now").mockImplementation(() => currentTime);

    const redis = new FakeRedisService(false);
    const { apiKeysService } = createApiKeysServiceHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(
        redis as unknown as RedisService,
        apiKeysService,
        createPersonalTokensHarness().service,
      ),
    );

    const expiring = await controller.start({ hostname: "ephemeral-host" });
    currentTime = baseTime + 601_000;

    expect(await controller.poll({ device_code: expiring.device_code })).toEqual({
      status: "expired",
    });
    await expect(controller.getStatus(expiring.user_code)).rejects.toBeInstanceOf(
      NotFoundException,
    );
    await expect(controller.approve(OWNER_AUTH, expiring.user_code)).rejects.toBeInstanceOf(
      NotFoundException,
    );

    // Approve with only 5s left: resolved TTL is clamped to at least 60s.
    currentTime = baseTime;
    const nearExpiry = await controller.start({ hostname: "late-approve-host" });
    currentTime = baseTime + 595_000;
    await controller.approve(OWNER_AUTH, nearExpiry.user_code);

    currentTime = baseTime + 625_000;
    const polled = await controller.poll({ device_code: nearExpiry.device_code });
    expect(polled.status).toBe("approved");
  });

  it("truncates minted API key name to 120 characters and validates payloads/user codes", async () => {
    const redis = new FakeRedisService(false);
    const { apiKeysService, createdNames } = createApiKeysServiceHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(
        redis as unknown as RedisService,
        apiKeysService,
        createPersonalTokensHarness().service,
      ),
    );

    const longHostname = "h".repeat(120);
    const started = await controller.start({ hostname: longHostname });
    await controller.approve(OWNER_AUTH, started.user_code);
    expect(createdNames[0]).toHaveLength(120);
    expect(createdNames[0]).toBe(`${longHostname}-agent`.slice(0, 120));

    expect(normalizeUserCode("ab23-cd45")).toBe("AB23-CD45");
    expect(normalizeUserCode("AB23CD45")).toBe("AB23-CD45");
    expect(normalizeUserCode("O0I1-ABCD")).toBeNull();
    expect(normalizeUserCode("SHORT")).toBeNull();

    await expect(controller.getStatus("INVALID!")).rejects.toBeInstanceOf(NotFoundException);
    await expect(controller.start({ hostname: "   " })).rejects.toBeInstanceOf(BadRequestException);
    await expect(controller.start({ hostname: "a".repeat(121) })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(controller.poll({ device_code: "too-short" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });

  it("issues a personal write token (not an ingest key) for the CLI flow, approvable by members", async () => {
    const redis = new FakeRedisService(false);
    const { apiKeysService, createdNames } = createApiKeysServiceHarness();
    const tokens = createPersonalTokensHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(redis as unknown as RedisService, apiKeysService, tokens.service),
    );

    const started = await controller.start({ client: "cli", hostname: "dev-laptop" });
    const status = await controller.getStatus(started.user_code);
    expect(status.client).toBe("cli");

    const approved = await controller.approve(MEMBER_AUTH, started.user_code);
    expect(approved.status).toBe("approved");
    expect(approved.client).toBe("cli");
    expect(createdNames).toEqual([]);
    expect(tokens.inserted).toEqual([
      { userId: USER_ID, organizationId: ORG_ID, name: "dev-laptop-cli", scope: "write" },
    ]);

    const delivered = await controller.poll({ device_code: started.device_code });
    expect(delivered.status).toBe("approved");
    if (delivered.status !== "approved" || !("client" in delivered)) {
      throw new Error("expected a CLI approval payload");
    }
    expect(delivered.token).toMatch(/^clp_[0-9a-f]{64}$/);
    expect(delivered.token_id).toBe(approved.client === "cli" ? approved.personalTokenId : "");
    expect(delivered.scope).toBe("write");
    expect(delivered.organization_id).toBe(ORG_ID);
    expect("api_key" in delivered).toBe(false);
    expect(await controller.poll({ device_code: started.device_code })).toEqual({
      status: "expired",
    });
  });

  it("lets members deny their own CLI login but keeps agent pairing owner/admin-only", async () => {
    const redis = new FakeRedisService(false);
    const { apiKeysService } = createApiKeysServiceHarness();
    const tokens = createPersonalTokensHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(redis as unknown as RedisService, apiKeysService, tokens.service),
    );

    const cli = await controller.start({ client: "cli", hostname: "dev-laptop" });
    expect((await controller.deny(MEMBER_AUTH, cli.user_code)).status).toBe("denied");
    expect(tokens.inserted).toEqual([]);

    const agent = await controller.start({ hostname: "web-01" });
    await expect(controller.approve(MEMBER_AUTH, agent.user_code)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(controller.start({ client: "browser", hostname: "x" })).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });

  it("treats pre-existing records without a client field as agent pairings", async () => {
    const redis = new FakeRedisService(true);
    const { apiKeysService, createdNames } = createApiKeysServiceHarness();
    const controller = new DeviceAuthController(
      new DeviceAuthService(
        redis as unknown as RedisService,
        apiKeysService,
        createPersonalTokensHarness().service,
      ),
    );
    const started = await controller.start({ hostname: "legacy-host" });
    const key = `device_pair:code:${started.device_code}`;
    const stored = redis.store.get(key);
    if (!stored) throw new Error("record not stored");
    const { client: _client, ...legacy } = stored.value as Record<string, unknown>;
    redis.store.set(key, { ...stored, value: legacy });

    expect((await controller.getStatus(started.user_code)).client).toBe("agent");
    await controller.approve(OWNER_AUTH, started.user_code);
    expect(createdNames).toEqual(["legacy-host-agent"]);
  });
});

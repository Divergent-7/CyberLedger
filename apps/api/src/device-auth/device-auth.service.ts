import { randomBytes } from "node:crypto";

import type { DeviceAuthClient } from "@cyberledger/contracts";
import {
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from "@nestjs/common";

import { ApiKeysService } from "../api-keys/api-keys.service.js";
import type { VerifiedUserAuth } from "../auth/auth.types.js";
import { PersonalTokensService } from "../personal-tokens/personal-tokens.service.js";
import { RedisService } from "../redis/redis.service.js";

interface DevicePairingBase {
  readonly deviceCode: string;
  readonly userCode: string;
  /** Absent on records written before the CLI flow existed; those are agent pairings. */
  readonly client?: DeviceAuthClient;
  readonly hostname: string;
  readonly osInfo: string | null;
  readonly createdAt: string;
  readonly expiresAt: string;
}

export type DevicePairingRecord =
  | (DevicePairingBase & { readonly status: "pending" })
  | (DevicePairingBase & {
      readonly status: "approved";
      readonly client?: "agent";
      readonly organizationId: string;
      readonly apiKeyId: string;
      readonly apiKey: string;
      readonly approvedBy: string;
    })
  | (DevicePairingBase & {
      readonly status: "approved";
      readonly client: "cli";
      readonly organizationId: string;
      readonly personalTokenId: string;
      readonly personalToken: string;
      readonly approvedBy: string;
    })
  | (DevicePairingBase & { readonly status: "denied" });

export interface DeviceAuthStartInput {
  readonly client: DeviceAuthClient;
  readonly hostname: string;
  readonly osInfo: string | null;
}

export interface DeviceAuthStartResponse {
  readonly device_code: string;
  readonly user_code: string;
  readonly verification_uri: string;
  readonly verification_uri_complete: string;
  readonly expires_in: number;
  readonly interval: number;
}

export type DeviceAuthPollResponse =
  | { readonly status: "expired" }
  | { readonly status: "pending"; readonly interval: number }
  | { readonly status: "denied" }
  | {
      readonly status: "approved";
      readonly api_key: string;
      readonly api_key_id: string;
      readonly organization_id: string;
      readonly hostname: string;
    }
  | {
      readonly status: "approved";
      readonly client: "cli";
      readonly token: string;
      readonly token_id: string;
      readonly scope: "write";
      readonly organization_id: string;
      readonly hostname: string;
    };

export interface DeviceAuthStatusResponse {
  readonly status: DevicePairingRecord["status"];
  readonly client: DeviceAuthClient;
  readonly userCode: string;
  readonly hostname: string;
  readonly osInfo: string | null;
  readonly expiresAt: string;
}

export type DeviceAuthApproveResponse =
  | {
      readonly status: "approved";
      readonly client: "agent";
      readonly userCode: string;
      readonly hostname: string;
      readonly apiKeyId: string;
      readonly organizationId: string;
    }
  | {
      readonly status: "approved";
      readonly client: "cli";
      readonly userCode: string;
      readonly hostname: string;
      readonly personalTokenId: string;
      readonly organizationId: string;
    };

export interface DeviceAuthDenyResponse {
  readonly status: "denied";
  readonly userCode: string;
  readonly hostname: string;
}

interface UserCodePointer {
  readonly deviceCode: string;
}

interface MemoryRecordEntry {
  readonly record: DevicePairingRecord;
  readonly expiresAtMs: number;
}

interface MemoryUserPointerEntry {
  readonly deviceCode: string;
  readonly expiresAtMs: number;
}

const USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const USER_CODE_PATTERN = /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$/;
const DEVICE_PAIR_TTL_SECONDS = 600;
const DEVICE_PAIR_POLL_INTERVAL_SECONDS = 3;
const MIN_RESOLVED_TTL_SECONDS = 60;
const DEFAULT_DASHBOARD_URL = "https://app.cyberledger.dev";
const DEVICE_AUTH_ADMIN_ROLES = new Set<string>(["owner", "admin"]);

function codeKey(deviceCode: string): string {
  return `device_pair:code:${deviceCode}`;
}

function userKey(normalizedUserCode: string): string {
  return `device_pair:user:${normalizedUserCode}`;
}

function claimKey(deviceCode: string): string {
  return `device_pair:claim:${deviceCode}`;
}

export function normalizeUserCode(raw: string): string | null {
  const stripped = raw.toUpperCase().replace(/[-\s]+/g, "");
  if (!USER_CODE_PATTERN.test(stripped)) {
    return null;
  }
  return `${stripped.slice(0, 4)}-${stripped.slice(4)}`;
}

function generateDeviceCode(): string {
  return randomBytes(32).toString("hex");
}

function generateUserCode(): string {
  const bytes = randomBytes(8);
  let raw = "";
  for (let i = 0; i < 8; i += 1) {
    const byte = bytes[i] ?? 0;
    raw += USER_CODE_ALPHABET[byte & 31];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

function getVerificationUri(): string {
  const base = (process.env.DASHBOARD_URL?.trim() || DEFAULT_DASHBOARD_URL).replace(/\/+$/, "");
  return `${base}/pair`;
}

function clientOf(record: DevicePairingRecord): DeviceAuthClient {
  return record.client ?? "agent";
}

/**
 * Agent pairings mint an org-wide ingest key, so only owners/admins may decide them. CLI logins
 * mint a personal token for the approving user, so any member may approve or deny their own login.
 */
function assertCanDecide(auth: VerifiedUserAuth, record: DevicePairingRecord): void {
  if (clientOf(record) === "agent" && !DEVICE_AUTH_ADMIN_ROLES.has(auth.role)) {
    throw new ForbiddenException("Only organization owners and admins can manage device pairing");
  }
}

@Injectable()
export class DeviceAuthService {
  private readonly memoryByCode = new Map<string, MemoryRecordEntry>();
  private readonly memoryCodeByUser = new Map<string, MemoryUserPointerEntry>();
  private readonly memoryClaimExpiresAtMs = new Map<string, number>();

  constructor(
    private readonly redis: RedisService,
    private readonly apiKeysService: ApiKeysService,
    private readonly personalTokens: PersonalTokensService,
  ) {}

  async start(input: DeviceAuthStartInput): Promise<DeviceAuthStartResponse> {
    const nowMs = Date.now();
    const deviceCode = generateDeviceCode();
    const userCode = generateUserCode();
    const record: DevicePairingRecord = {
      status: "pending",
      deviceCode,
      userCode,
      client: input.client,
      hostname: input.hostname,
      osInfo: input.osInfo,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + DEVICE_PAIR_TTL_SECONDS * 1000).toISOString(),
    };

    await this.saveRecord(record, DEVICE_PAIR_TTL_SECONDS);

    const verificationUri = getVerificationUri();
    return {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: verificationUri,
      verification_uri_complete: `${verificationUri}?code=${userCode}`,
      expires_in: DEVICE_PAIR_TTL_SECONDS,
      interval: DEVICE_PAIR_POLL_INTERVAL_SECONDS,
    };
  }

  async poll(deviceCode: string): Promise<DeviceAuthPollResponse> {
    const record = await this.getRecordByDeviceCode(deviceCode);
    if (!record) {
      return { status: "expired" };
    }

    if (record.status === "pending") {
      return {
        status: "pending",
        interval: DEVICE_PAIR_POLL_INTERVAL_SECONDS,
      };
    }

    if (record.status === "denied") {
      await this.deleteRecord(record.deviceCode, record.userCode);
      return { status: "denied" };
    }

    await this.deleteRecord(record.deviceCode, record.userCode);
    if (record.client === "cli") {
      return {
        status: "approved",
        client: "cli",
        token: record.personalToken,
        token_id: record.personalTokenId,
        scope: "write",
        organization_id: record.organizationId,
        hostname: record.hostname,
      };
    }
    return {
      status: "approved",
      api_key: record.apiKey,
      api_key_id: record.apiKeyId,
      organization_id: record.organizationId,
      hostname: record.hostname,
    };
  }

  async getStatusByUserCode(rawUserCode: string): Promise<DeviceAuthStatusResponse> {
    const record = await this.requireRecordByUserCode(rawUserCode);
    return {
      status: record.status,
      client: clientOf(record),
      userCode: record.userCode,
      hostname: record.hostname,
      osInfo: record.osInfo,
      expiresAt: record.expiresAt,
    };
  }

  async approve(auth: VerifiedUserAuth, rawUserCode: string): Promise<DeviceAuthApproveResponse> {
    const record = await this.requireRecordByUserCode(rawUserCode);
    assertCanDecide(auth, record);
    if (record.status !== "pending") {
      throw new ConflictException(`Pairing code has already been ${record.status}`);
    }

    const base = {
      deviceCode: record.deviceCode,
      userCode: record.userCode,
      client: clientOf(record),
      hostname: record.hostname,
      osInfo: record.osInfo,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
    };
    const ttlSeconds = this.computeResolvedTtlSeconds(record.expiresAt);
    await this.claimDecision(record.deviceCode, ttlSeconds);

    if (clientOf(record) === "cli") {
      const created = await this.mintUnderClaim(record.deviceCode, () =>
        this.personalTokens.create(auth, {
          name: `${record.hostname}-cli`.slice(0, 120),
          scope: "write",
          expiresInDays: null,
        }),
      );
      await this.saveRecord(
        {
          ...base,
          status: "approved",
          client: "cli",
          organizationId: created.organizationId,
          personalTokenId: created.id,
          personalToken: created.token,
          approvedBy: auth.userId,
        },
        ttlSeconds,
      );
      return {
        status: "approved",
        client: "cli",
        userCode: record.userCode,
        hostname: record.hostname,
        personalTokenId: created.id,
        organizationId: created.organizationId,
      };
    }

    const keyName = `${record.hostname}-agent`.slice(0, 120);
    const createdKey = await this.mintUnderClaim(record.deviceCode, () =>
      this.apiKeysService.create(auth, keyName),
    );
    await this.saveRecord(
      {
        ...base,
        status: "approved",
        client: "agent",
        organizationId: createdKey.organizationId,
        apiKeyId: createdKey.id,
        apiKey: createdKey.apiKey,
        approvedBy: auth.userId,
      },
      ttlSeconds,
    );

    return {
      status: "approved",
      client: "agent",
      userCode: record.userCode,
      hostname: record.hostname,
      apiKeyId: createdKey.id,
      organizationId: createdKey.organizationId,
    };
  }

  async deny(auth: VerifiedUserAuth, rawUserCode: string): Promise<DeviceAuthDenyResponse> {
    const record = await this.requireRecordByUserCode(rawUserCode);
    assertCanDecide(auth, record);
    if (record.status !== "pending") {
      throw new ConflictException(`Pairing code has already been ${record.status}`);
    }

    const deniedRecord: DevicePairingRecord = {
      status: "denied",
      deviceCode: record.deviceCode,
      userCode: record.userCode,
      client: clientOf(record),
      hostname: record.hostname,
      osInfo: record.osInfo,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
    };

    const ttlSeconds = this.computeResolvedTtlSeconds(record.expiresAt);
    await this.claimDecision(record.deviceCode, ttlSeconds);
    await this.saveRecord(deniedRecord, ttlSeconds);

    return {
      status: "denied",
      userCode: deniedRecord.userCode,
      hostname: deniedRecord.hostname,
    };
  }

  /**
   * Concurrent approve/deny calls can all read the same pending record, so only the caller that
   * claims the code decides it. The claim outlives the record (it expires on its own), so a
   * caller that stalled past the agent's poll cannot claim a consumed code.
   */
  private async claimDecision(deviceCode: string, ttlSeconds: number): Promise<void> {
    if (this.redis.isConfigured()) {
      if (!(await this.redis.setNxEx(claimKey(deviceCode), "1", ttlSeconds))) {
        throw new ConflictException("Pairing code is already being decided");
      }
      return;
    }

    // Check and set with no await in between, so the claim is atomic within this process.
    const nowMs = Date.now();
    const claimExpiresAtMs = this.memoryClaimExpiresAtMs.get(deviceCode);
    if (claimExpiresAtMs !== undefined && claimExpiresAtMs > nowMs) {
      throw new ConflictException("Pairing code is already being decided");
    }
    this.memoryClaimExpiresAtMs.set(deviceCode, nowMs + ttlSeconds * 1000);
  }

  /** Releases the claim when minting fails, so the code can still be approved. */
  private async mintUnderClaim<T>(deviceCode: string, mint: () => Promise<T>): Promise<T> {
    try {
      return await mint();
    } catch (error) {
      if (this.redis.isConfigured()) {
        await this.redis.del(claimKey(deviceCode));
      } else {
        this.memoryClaimExpiresAtMs.delete(deviceCode);
      }
      throw error;
    }
  }

  private computeResolvedTtlSeconds(expiresAt: string): number {
    const remainingSeconds = Math.ceil((Date.parse(expiresAt) - Date.now()) / 1000);
    return Math.max(MIN_RESOLVED_TTL_SECONDS, remainingSeconds);
  }

  private async requireRecordByUserCode(rawUserCode: string): Promise<DevicePairingRecord> {
    const normalized = normalizeUserCode(rawUserCode);
    if (!normalized) {
      throw new NotFoundException("Pairing code not found or expired");
    }

    const record = await this.getRecordByUserCode(normalized);
    if (!record) {
      throw new NotFoundException("Pairing code not found or expired");
    }

    return record;
  }

  private async getRecordByUserCode(
    normalizedUserCode: string,
  ): Promise<DevicePairingRecord | null> {
    if (this.redis.isConfigured()) {
      const pointer = await this.redis.getJson<UserCodePointer>(userKey(normalizedUserCode));
      if (!pointer?.deviceCode) {
        return null;
      }
      return this.getRecordByDeviceCode(pointer.deviceCode);
    }

    const pointer = this.memoryCodeByUser.get(normalizedUserCode);
    if (!pointer) {
      return null;
    }

    if (pointer.expiresAtMs <= Date.now()) {
      this.memoryCodeByUser.delete(normalizedUserCode);
      return null;
    }

    return this.getRecordByDeviceCode(pointer.deviceCode);
  }

  private async getRecordByDeviceCode(deviceCode: string): Promise<DevicePairingRecord | null> {
    const nowMs = Date.now();

    if (this.redis.isConfigured()) {
      const record = await this.redis.getJson<DevicePairingRecord>(codeKey(deviceCode));
      if (!record) {
        return null;
      }
      if (record.status === "pending" && Date.parse(record.expiresAt) <= nowMs) {
        await this.deleteRecord(record.deviceCode, record.userCode);
        return null;
      }
      return record;
    }

    const entry = this.memoryByCode.get(deviceCode);
    if (!entry) {
      return null;
    }

    if (
      entry.expiresAtMs <= nowMs ||
      (entry.record.status === "pending" && Date.parse(entry.record.expiresAt) <= nowMs)
    ) {
      await this.deleteRecord(entry.record.deviceCode, entry.record.userCode);
      return null;
    }

    return entry.record;
  }

  private async saveRecord(record: DevicePairingRecord, ttlSeconds: number): Promise<void> {
    if (this.redis.isConfigured()) {
      const pointer: UserCodePointer = { deviceCode: record.deviceCode };
      await Promise.all([
        this.redis.setJson(codeKey(record.deviceCode), record, ttlSeconds),
        this.redis.setJson(userKey(record.userCode), pointer, ttlSeconds),
      ]);
      return;
    }

    const expiresAtMs = Date.now() + ttlSeconds * 1000;
    this.memoryByCode.set(record.deviceCode, { record, expiresAtMs });
    this.memoryCodeByUser.set(record.userCode, {
      deviceCode: record.deviceCode,
      expiresAtMs,
    });
  }

  private async deleteRecord(deviceCode: string, userCode: string): Promise<void> {
    if (this.redis.isConfigured()) {
      await Promise.all([this.redis.del(codeKey(deviceCode)), this.redis.del(userKey(userCode))]);
      return;
    }

    this.memoryByCode.delete(deviceCode);
    this.memoryCodeByUser.delete(userCode);
  }
}

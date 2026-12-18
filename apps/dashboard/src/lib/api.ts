import type {
  ApiAllowlist,
  ApiCreatedKey,
  ApiCreatedPersonalToken,
  ApiDevicePairingDecision,
  ApiDevicePairingLookup,
  ApiHost,
  ApiIncident,
  ApiIncidentDetail,
  ApiKeyMetadata,
  ApiLogsResponse,
  ApiMitigationWithDeliveries,
  ApiOrganizationSettings,
  ApiPersonalToken,
  CustomFieldMappings,
  IncidentSeverity,
  IncidentStatus,
  LogSourceLayer,
  NoiseFilterRules,
  PersonalTokenScope,
} from "@/lib/types";

const env = import.meta.env as Record<string, string | undefined>;

export const WWW_URL = (env.VITE_WWW_URL ?? "http://localhost:3000").replace(/\/+$/, "");
export const API_URL = (env.VITE_API_URL ?? "http://localhost:4000").replace(/\/+$/, "");

export class ApiRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
  }
}

export interface ApiClientConfig {
  readonly getToken: () => string | null;
  readonly getOrganizationId: () => string | null;
  readonly refreshToken: () => Promise<string | null>;
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

async function extractErrorMessage(response: Response): Promise<string> {
  try {
    const payload = (await response.json()) as {
      message?: string | string[];
      error?: string;
      issues?: { path?: string; message?: string }[];
    };
    if (Array.isArray(payload.issues) && payload.issues.length > 0) {
      const first = payload.issues[0];
      if (first?.message) {
        return first.path ? `${first.path}: ${first.message}` : first.message;
      }
    }
    if (typeof payload.message === "string" && payload.message.trim()) {
      return payload.message;
    }
    if (Array.isArray(payload.message) && payload.message.length > 0) {
      return payload.message.join("; ");
    }
    if (typeof payload.error === "string" && payload.error.trim()) {
      return payload.error;
    }
  } catch {
    // Ignore non-JSON error bodies.
  }
  return response.statusText || `HTTP ${response.status}`;
}

export class CyberLedgerApiClient {
  private refreshInFlight: Promise<string | null> | null = null;

  constructor(private readonly config: ApiClientConfig) {}

  /** Concurrent 401s share one refresh instead of each minting a new session token. */
  private refreshToken(): Promise<string | null> {
    this.refreshInFlight ??= this.config.refreshToken().finally(() => {
      this.refreshInFlight = null;
    });
    return this.refreshInFlight;
  }

  private async request<T>(
    path: string,
    init: {
      method?: "GET" | "POST" | "PATCH" | "DELETE";
      body?: unknown;
      signal?: AbortSignal;
    } = {},
    allowRefresh = true,
  ): Promise<T> {
    const token = this.config.getToken();
    const organizationId = this.config.getOrganizationId();
    if (!token) {
      throw new ApiRequestError(401, "Missing API authentication token");
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
    };
    if (organizationId) {
      headers["x-organization-id"] = organizationId;
    }
    if (init.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const response = await fetch(`${API_URL}${path}`, {
      method: init.method ?? "GET",
      headers,
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      signal: init.signal,
    });

    if (response.status === 401 && allowRefresh) {
      const current = this.config.getToken();
      const refreshed = current && current !== token ? current : await this.refreshToken();
      if (refreshed) {
        return this.request<T>(path, init, false);
      }
    }

    if (!response.ok) {
      const message = await extractErrorMessage(response);
      throw new ApiRequestError(response.status, message);
    }

    return (await response.json()) as T;
  }

  async listIncidents(
    params: {
      status?: IncidentStatus;
      severity?: IncidentSeverity;
      attacker_ip?: string;
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ): Promise<ApiIncident[]> {
    const query = buildQuery(params);
    const data = await this.request<{ incidents: ApiIncident[] }>(`/api/v1/incidents${query}`, {
      signal,
    });
    return data.incidents;
  }

  async getIncidentDetail(id: string, signal?: AbortSignal): Promise<ApiIncidentDetail> {
    return this.request<ApiIncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`, {
      signal,
    });
  }

  async updateIncidentStatus(id: string, status: IncidentStatus): Promise<ApiIncident> {
    return this.request<ApiIncident>(`/api/v1/incidents/${encodeURIComponent(id)}/status`, {
      method: "PATCH",
      body: { status },
    });
  }

  async listLogs(
    params: {
      source_layer?: LogSourceLayer;
      src_ip?: string;
      host_id?: string;
      incident_id?: string;
      outcome?: string;
      search?: string;
      from?: string;
      to?: string;
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ): Promise<ApiLogsResponse> {
    const query = buildQuery(params);
    return this.request<ApiLogsResponse>(`/api/v1/logs${query}`, { signal });
  }

  async listHosts(signal?: AbortSignal): Promise<ApiHost[]> {
    const data = await this.request<{ hosts: ApiHost[] }>("/api/v1/hosts", { signal });
    return data.hosts;
  }

  async deleteHost(id: string): Promise<ApiHost> {
    const data = await this.request<{ host: ApiHost }>(`/api/v1/hosts/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    return data.host;
  }

  async listMitigations(
    params: {
      target_ip?: string;
      action?: "block" | "unblock";
      limit?: number;
      offset?: number;
    } = {},
    signal?: AbortSignal,
  ): Promise<ApiMitigationWithDeliveries[]> {
    const query = buildQuery(params);
    const data = await this.request<{ mitigations: ApiMitigationWithDeliveries[] }>(
      `/api/v1/mitigations${query}`,
      { signal },
    );
    return data.mitigations;
  }

  async blockIp(input: {
    target_ip: string;
    incident_id?: string | null;
    duration_minutes?: number | null;
  }): Promise<ApiMitigationWithDeliveries> {
    return this.request<ApiMitigationWithDeliveries>("/api/v1/mitigations/block", {
      method: "POST",
      body: input,
    });
  }

  async unblockIp(input: {
    target_ip: string;
    incident_id?: string | null;
  }): Promise<ApiMitigationWithDeliveries> {
    return this.request<ApiMitigationWithDeliveries>("/api/v1/mitigations/unblock", {
      method: "POST",
      body: input,
    });
  }

  async listAllowlists(signal?: AbortSignal): Promise<ApiAllowlist[]> {
    const data = await this.request<{ allowlists: ApiAllowlist[] }>("/api/v1/allowlists", {
      signal,
    });
    return data.allowlists;
  }

  async createAllowlist(input: { cidr: string; label: string }): Promise<ApiAllowlist> {
    return this.request<ApiAllowlist>("/api/v1/allowlists", {
      method: "POST",
      body: input,
    });
  }

  async deleteAllowlist(id: string): Promise<ApiAllowlist> {
    return this.request<ApiAllowlist>(`/api/v1/allowlists/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async listApiKeys(signal?: AbortSignal): Promise<ApiKeyMetadata[]> {
    const data = await this.request<{ keys: ApiKeyMetadata[] }>("/api/v1/api-keys", { signal });
    return data.keys;
  }

  async createApiKey(name: string): Promise<ApiCreatedKey> {
    return this.request<ApiCreatedKey>("/api/v1/api-keys", {
      method: "POST",
      body: { name },
    });
  }

  async revokeApiKey(id: string): Promise<ApiKeyMetadata> {
    return this.request<ApiKeyMetadata>(`/api/v1/api-keys/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async listPersonalTokens(signal?: AbortSignal): Promise<ApiPersonalToken[]> {
    const data = await this.request<{ tokens: ApiPersonalToken[] }>("/api/v1/personal-tokens", {
      signal,
    });
    return data.tokens;
  }

  async createPersonalToken(input: {
    name: string;
    scope: PersonalTokenScope;
    expires_in_days: number | null;
  }): Promise<ApiCreatedPersonalToken> {
    return this.request<ApiCreatedPersonalToken>("/api/v1/personal-tokens", {
      method: "POST",
      body: input,
    });
  }

  async revokePersonalToken(id: string): Promise<ApiPersonalToken> {
    return this.request<ApiPersonalToken>(`/api/v1/personal-tokens/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  async getSettings(signal?: AbortSignal): Promise<ApiOrganizationSettings> {
    return this.request<ApiOrganizationSettings>("/api/v1/settings", { signal });
  }

  async updateSettings(input: {
    auto_block_enabled?: boolean;
    auto_block_threshold?: number;
    default_block_duration_min?: number;
    noise_filter_enabled?: boolean;
    noise_filter_rules?: NoiseFilterRules;
    custom_field_mappings?: CustomFieldMappings;
  }): Promise<ApiOrganizationSettings> {
    return this.request<ApiOrganizationSettings>("/api/v1/settings", {
      method: "PATCH",
      body: input,
    });
  }

  async resetTelemetry(): Promise<{
    cleared: true;
    logsDeleted: number;
    incidentsDeleted: number;
    mitigationsDeleted: number;
  }> {
    return this.request("/api/v1/settings/reset-telemetry", {
      method: "POST",
      body: {},
    });
  }

  async getDevicePairing(userCode: string, signal?: AbortSignal): Promise<ApiDevicePairingLookup> {
    return this.request<ApiDevicePairingLookup>(
      `/api/v1/device-auth/${encodeURIComponent(userCode)}`,
      { signal },
    );
  }

  async approveDevicePairing(userCode: string): Promise<ApiDevicePairingDecision> {
    return this.request<ApiDevicePairingDecision>(
      `/api/v1/device-auth/${encodeURIComponent(userCode)}/approve`,
      { method: "POST" },
    );
  }

  async denyDevicePairing(userCode: string): Promise<ApiDevicePairingDecision> {
    return this.request<ApiDevicePairingDecision>(
      `/api/v1/device-auth/${encodeURIComponent(userCode)}/deny`,
      { method: "POST" },
    );
  }
}

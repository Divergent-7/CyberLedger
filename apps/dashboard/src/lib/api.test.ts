import { afterEach, describe, expect, it, mock } from "bun:test";

import { CyberLedgerApiClient } from "./api";

const realFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("CyberLedgerApiClient token refresh", () => {
  it("refreshes once when concurrent requests all get 401", async () => {
    let token = "expired";
    let fetchCalls = 0;
    const allSent = Promise.withResolvers<void>();
    globalThis.fetch = mock((_url: string | URL | Request, init?: RequestInit) => {
      fetchCalls += 1;
      if (fetchCalls === 7) allSent.resolve();
      const auth = new Headers(init?.headers).get("Authorization");
      const status = auth === "Bearer fresh" ? 200 : 401;
      return Promise.resolve(Response.json([], { status }));
    }) as unknown as typeof fetch;

    const refreshGate = Promise.withResolvers<void>();
    const refreshToken = mock(async () => {
      await refreshGate.promise;
      token = "fresh";
      return token;
    });
    const client = new CyberLedgerApiClient({
      getToken: () => token,
      getOrganizationId: () => "org-1",
      refreshToken,
    });

    const requests = Array.from({ length: 7 }, () => client.listHosts());
    await allSent.promise;
    refreshGate.resolve();
    const results = await Promise.all(requests);

    expect(results).toHaveLength(7);
    expect(refreshToken).toHaveBeenCalledTimes(1);
  });
});

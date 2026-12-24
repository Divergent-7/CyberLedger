/** Shared CLI test harness: real `run()`, HTTP mocked at the fetch boundary. */
import { afterAll } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { CliDeps } from "./context.js";
import type { FetchLike } from "./http.js";
import { run } from "./program.js";

export const API = "https://api.cyberledger.dev";
export const ORG_ID = "22222222-2222-4222-8222-222222222222";
export const USER_ID = "11111111-1111-4111-8111-111111111111";
export const ID = "33333333-3333-4333-8333-333333333333";
export const TOKEN = `clp_${"a".repeat(64)}`;
export const OTHER_TOKEN = `clp_${"b".repeat(64)}`;

const tempDirs: string[] = [];
afterAll(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

/** A fresh empty directory, removed after the test file finishes. */
export function newTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "cyberledger-cli-test-"));
  tempDirs.push(dir);
  return dir;
}

export function newConfigDir(): string {
  return join(newTempDir(), "cyberledger-cli");
}

export interface RecordedCall {
  readonly method: string;
  readonly url: URL;
  readonly headers: Record<string, string>;
  readonly body: unknown;
}

export type Route = (call: RecordedCall) => Response;
export const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** A 200 whose body breaks after a few bytes, like a connection reset mid-response. */
export const resetMidBody = (): Response =>
  new Response(
    new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"logs":['));
        controller.error(new Error("ECONNRESET"));
      },
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );

export function harness(
  routes: Record<string, Route | Route[]> = {},
  overrides: Partial<CliDeps> = {},
) {
  const calls: RecordedCall[] = [];
  const stdout: string[] = [];
  const stderr: string[] = [];
  const sleeps: number[] = [];
  let clock = Date.UTC(2026, 11, 17);
  const queues = new Map<string, Route[]>();

  const fetchMock: FetchLike = (input, init) => {
    const url = new URL(String(input));
    const call: RecordedCall = {
      method: init.method ?? "GET",
      url,
      headers: init.headers as Record<string, string>,
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const key = `${call.method} ${url.pathname}`;
    const route = routes[key];
    if (Array.isArray(route)) {
      const queue = queues.get(key) ?? [...route];
      queues.set(key, queue);
      const next = queue.length > 1 ? queue.shift() : queue[0];
      return Promise.resolve(next ? next(call) : json(500, { message: "exhausted" }));
    }
    return Promise.resolve(route ? route(call) : json(404, { message: `No route for ${key}` }));
  };

  const deps: CliDeps = {
    fetch: fetchMock,
    env: {},
    stdout: (text) => stdout.push(text),
    stderr: (text) => stderr.push(text),
    drainStdout: () => Promise.resolve(),
    configDir: newConfigDir(),
    isTTY: false,
    stderrIsTTY: false,
    sleep: (ms) => {
      sleeps.push(ms);
      clock += ms;
      return Promise.resolve();
    },
    now: () => clock,
    openBrowser: () => Promise.resolve(true),
    hostname: () => "dev-laptop",
    osInfo: () => "linux 6.1",
    ...overrides,
  };

  return {
    deps,
    calls,
    sleeps,
    out: () => stdout.join(""),
    err: () => stderr.join(""),
    outJson: () => JSON.parse(stdout.join("")) as unknown,
    errJson: () => JSON.parse(stderr.join("")) as { error: Record<string, unknown> },
    run: (args: string[]) => run(args, deps),
  };
}

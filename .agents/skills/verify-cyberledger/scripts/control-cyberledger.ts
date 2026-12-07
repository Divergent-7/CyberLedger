#!/usr/bin/env bun
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "../../../..");
const REPO_HASH = createHash("sha256").update(REPO_ROOT).digest("hex").slice(0, 10);

type ServiceName = "api" | "www" | "dashboard" | "browser" | "worker";

interface RunState {
  runId: string;
  repoRoot: string;
  gitRev: string;
  startedAt: string;
  stateDir: string;
  evidenceDir: string;
  services: ServiceName[];
  ports: Partial<Record<"api" | "www" | "dashboard" | "cdp", number>>;
  urls: Partial<Record<"api" | "www" | "dashboard" | "cdp", string>>;
  pids: Partial<Record<ServiceName, number>>;
}

function getRunId(args: string[]): { runId: string; rest: string[] } {
  let runId = process.env.CYBERLEDGER_VERIFY_RUN_ID ?? "default";
  const rest: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--run-id" && args[i + 1]) {
      runId = args[i + 1];
      i += 1;
    } else {
      rest.push(args[i]);
    }
  }
  if (!/^[a-zA-Z0-9._-]+$/.test(runId)) {
    fail(`Invalid --run-id "${runId}": use only letters, digits, dots, underscores, or hyphens.`);
  }
  return { runId, rest };
}

function stateDirFor(runId: string): string {
  return path.join(os.tmpdir(), `cyberledger-verify-run-${runId}`);
}

function evidenceDirFor(runId: string): string {
  return (
    process.env.CYBERLEDGER_VERIFY_EVIDENCE_DIR ??
    path.join(os.tmpdir(), "cyberledger-verify-evidence", runId)
  );
}

function wwwLockPath(): string {
  return path.join(os.tmpdir(), `cyberledger-verify-www-${REPO_HASH}.lock`);
}

function fail(message: string): never {
  console.error(`Error: ${message}`);
  process.exit(1);
}

function loadState(runId: string): RunState {
  const file = path.join(stateDirFor(runId), "state.json");
  if (!fs.existsSync(file)) {
    fail(`No active verification run "${runId}" found at ${file}. Run "launch" first.`);
  }
  return JSON.parse(fs.readFileSync(file, "utf8")) as RunState;
}

function saveState(state: RunState): void {
  fs.mkdirSync(state.stateDir, { recursive: true });
  fs.writeFileSync(path.join(state.stateDir, "state.json"), `${JSON.stringify(state, null, 2)}\n`);
}

function getGitRev(): string {
  const proc = Bun.spawnSync(["git", "rev-parse", "--short", "HEAD"], {
    cwd: REPO_ROOT,
    stdout: "pipe",
    stderr: "pipe",
  });
  return proc.exitCode === 0 ? new TextDecoder().decode(proc.stdout).trim() : "unknown";
}

function isPidAlive(pid: number | undefined): boolean {
  if (!pid || !Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function killProcessGroup(pid: number): void {
  try {
    process.kill(-pid, "SIGTERM");
  } catch {
    try {
      process.kill(pid, "SIGTERM");
    } catch {
      // Already exited.
    }
  }
}

function forceKillProcessGroup(pid: number): void {
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already exited.
    }
  }
}

async function stopPids(pids: Partial<Record<ServiceName, number>>): Promise<void> {
  const alive = Object.values(pids).filter((p): p is number => isPidAlive(p));
  if (alive.length === 0) return;

  for (const pid of alive) {
    killProcessGroup(pid);
  }

  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline) {
    if (alive.every((pid) => !isPidAlive(pid))) return;
    await Bun.sleep(150);
  }

  for (const pid of alive) {
    if (isPidAlive(pid)) {
      forceKillProcessGroup(pid);
    }
  }
}

async function isPortFree(port: number, host = "127.0.0.1"): Promise<boolean> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once("error", () => resolve(false));
    server.once("listening", () => {
      server.close(() => resolve(true));
    });
    server.listen(port, host);
  });
}

async function pickPort(preferred: number, explicit?: number): Promise<number> {
  if (explicit !== undefined) {
    if (!(await isPortFree(explicit))) {
      fail(`Requested port ${explicit} is already in use.`);
    }
    return explicit;
  }
  for (let p = preferred; p < preferred + 200; p += 1) {
    if (await isPortFree(p)) return p;
  }
  fail(`Could not find a free port starting at ${preferred}.`);
}

function loadRepoEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  for (const file of [".env", ".env.local"]) {
    const full = path.join(REPO_ROOT, file);
    if (!fs.existsSync(full)) continue;
    for (const rawLine of fs.readFileSync(full, "utf8").split("\n")) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const idx = line.indexOf("=");
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim();
      let val = line.slice(idx + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      if (!(key in env) || env[key] === "") {
        env[key] = val;
      }
    }
  }
  return env;
}

function findChromeBinary(): string {
  if (process.env.CHROME_BIN && fs.existsSync(process.env.CHROME_BIN)) {
    return process.env.CHROME_BIN;
  }
  const pwCache = path.join(os.homedir(), ".cache", "ms-playwright");
  if (fs.existsSync(pwCache)) {
    const dirs = fs
      .readdirSync(pwCache)
      .filter((d) => d.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const d of dirs) {
      const candidate = path.join(pwCache, d, "chrome-linux64", "chrome");
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  for (const bin of ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"]) {
    const found = Bun.which(bin);
    if (found) return found;
  }
  throw new Error("No Chromium/Chrome binary found. Set CHROME_BIN or install Chromium.");
}

function spawnDetached(
  cmd: string[],
  opts: { cwd: string; env: Record<string, string>; logFile: string },
): number {
  fs.mkdirSync(path.dirname(opts.logFile), { recursive: true });
  const fd = fs.openSync(opts.logFile, "a");
  try {
    const proc = Bun.spawn(["setsid", ...cmd], {
      cwd: opts.cwd,
      env: opts.env,
      stdin: "ignore",
      stdout: fd,
      stderr: fd,
    });
    proc.unref();
    return proc.pid;
  } finally {
    fs.closeSync(fd);
  }
}

async function waitFor(
  label: string,
  check: () => Promise<boolean>,
  timeoutMs: number,
  logFile?: string,
  pid?: number,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pid !== undefined && !isPidAlive(pid)) {
      const tail = logFile && fs.existsSync(logFile) ? readTail(logFile, 40) : "";
      throw new Error(`${label} process (pid ${pid}) exited before becoming ready.\n${tail}`);
    }
    try {
      if (await check()) return;
    } catch {
      // Retry until timeout.
    }
    await Bun.sleep(300);
  }
  const tail = logFile && fs.existsSync(logFile) ? readTail(logFile, 40) : "";
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms.\n${tail}`);
}

function readTail(file: string, maxLines: number): string {
  const lines = fs.readFileSync(file, "utf8").split("\n");
  return lines.slice(-maxLines).join("\n");
}

function resolveEvidencePath(state: RunState, rawPath: string): string {
  const full = path.isAbsolute(rawPath) ? rawPath : path.join(state.evidenceDir, rawPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  return full;
}

// ---------- CDP Client ----------

class CdpClient {
  private ws: WebSocket;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.onmessage = (event) => {
      const msg = JSON.parse(String(event.data)) as {
        id?: number;
        result?: unknown;
        error?: { message?: string };
      };
      if (typeof msg.id === "number") {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) {
            entry.reject(new Error(msg.error.message ?? "CDP command failed"));
          } else {
            entry.resolve(msg.result);
          }
        }
      }
    };
    ws.onerror = () => {
      for (const [, p] of this.pending) {
        p.reject(new Error("CDP WebSocket error"));
      }
      this.pending.clear();
    };
  }

  static async connect(wsUrl: string): Promise<CdpClient> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => {
        ws.close();
        reject(new Error(`Timed out connecting to CDP at ${wsUrl}`));
      }, 10_000);
      ws.onopen = () => {
        clearTimeout(timer);
        resolve(new CdpClient(ws));
      };
      ws.onerror = () => {
        clearTimeout(timer);
        reject(new Error(`Failed to connect to CDP at ${wsUrl}`));
      };
    });
  }

  send<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
  ): Promise<T> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout on ${method}`));
      }, 20_000);
      this.pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value as T);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close(): void {
    this.ws.close();
  }
}

interface CdpTarget {
  id: string;
  type: string;
  url: string;
  webSocketDebuggerUrl?: string;
}

async function connectActivePage(state: RunState): Promise<CdpClient> {
  if (!state.urls.cdp) {
    fail("Browser service was not launched in this run.");
  }
  const res = await fetch(`${state.urls.cdp}/json/list`);
  if (!res.ok) fail(`CDP endpoint unavailable at ${state.urls.cdp}`);
  const targets = (await res.json()) as CdpTarget[];
  let page = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
  if (!page) {
    const created = await fetch(`${state.urls.cdp}/json/new?about:blank`, { method: "PUT" });
    page = (await created.json()) as CdpTarget;
  }
  if (!page?.webSocketDebuggerUrl) {
    fail("No inspectable Chrome page target found.");
  }
  const client = await CdpClient.connect(page.webSocketDebuggerUrl);
  await client.send("Page.enable");
  await client.send("Runtime.enable");
  await client.send("DOM.enable");
  await client.send("Accessibility.enable");
  return client;
}

async function evalInPage<T>(client: CdpClient, expression: string): Promise<T> {
  const res = await client.send<{
    result?: { value?: T; description?: string };
    exceptionDetails?: { text?: string; exception?: { description?: string } };
  }>("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (res.exceptionDetails) {
    const detail =
      res.exceptionDetails.exception?.description ??
      res.exceptionDetails.text ??
      "Evaluation error";
    throw new Error(detail);
  }
  return res.result?.value as T;
}

function buildLocateElementJs(opts: {
  role?: string;
  name?: string;
  text?: string;
  label?: string;
  selector?: string;
  index: number;
}): string {
  return `(() => {
    const opts = ${JSON.stringify(opts)};
    const norm = (s) => (s || "").replace(/\\s+/g, " ").trim();
    const isVisible = (el) => {
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) return false;
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    };
    const getRole = (el) => {
      const explicit = el.getAttribute("role");
      if (explicit) return explicit.toLowerCase();
      const tag = el.tagName.toLowerCase();
      if (tag === "button") return "button";
      if (tag === "a" && el.hasAttribute("href")) return "link";
      if (tag === "select") return "combobox";
      if (tag === "textarea") return "textbox";
      if (tag === "tr") return "row";
      if (tag === "h1" || tag === "h2" || tag === "h3" || tag === "h4" || tag === "h5" || tag === "h6") return "heading";
      if (tag === "input") {
        const type = (el.getAttribute("type") || "text").toLowerCase();
        if (type === "checkbox") return "checkbox";
        if (type === "radio") return "radio";
        if (type === "search") return "searchbox";
        if (type === "submit" || type === "button" || type === "reset") return "button";
        return "textbox";
      }
      return tag;
    };
    const getName = (el) => {
      const ariaLabel = el.getAttribute("aria-label");
      if (ariaLabel) return norm(ariaLabel);
      const labelledBy = el.getAttribute("aria-labelledby");
      if (labelledBy) {
        const text = labelledBy.split(/\\s+/).map((id) => norm(document.getElementById(id)?.textContent || "")).filter(Boolean).join(" ");
        if (text) return text;
      }
      if (el.id) {
        const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
        if (lbl) return norm(lbl.textContent);
      }
      const parentLabel = el.closest("label");
      if (parentLabel) return norm(parentLabel.textContent);
      const tag = el.tagName.toLowerCase();
      if (tag === "input" && (el.type === "submit" || el.type === "button")) return norm(el.value);
      const txt = norm(el.innerText || el.textContent);
      if (txt) return txt;
      return norm(el.getAttribute("placeholder") || el.getAttribute("title") || el.getAttribute("alt") || "");
    };

    let candidates;
    if (opts.selector) {
      candidates = Array.from(document.querySelectorAll(opts.selector)).filter(isVisible);
    } else if (opts.label) {
      const targetLabel = opts.label.toLowerCase();
      candidates = Array.from(document.querySelectorAll("input, textarea, select")).filter((el) => {
        if (!isVisible(el)) return false;
        const name = getName(el).toLowerCase();
        return name === targetLabel || name.includes(targetLabel);
      });
    } else {
      candidates = Array.from(document.querySelectorAll("*")).filter((el) => {
        if (!isVisible(el)) return false;
        if (opts.role && getRole(el) !== opts.role.toLowerCase()) return false;
        if (opts.name) {
          const n = getName(el).toLowerCase();
          const want = opts.name.toLowerCase();
          if (n !== want && !n.includes(want)) return false;
        }
        if (opts.text) {
          const t = norm(el.innerText || el.textContent).toLowerCase();
          if (!t.includes(opts.text.toLowerCase())) return false;
        }
        return true;
      });
      if (opts.name && candidates.length > 1) {
        const exact = candidates.filter((el) => getName(el).toLowerCase() === opts.name.toLowerCase());
        if (exact.length > 0) candidates = exact;
      }
    }
    return candidates[opts.index] || null;
  })()`;
}

// ---------- Commands ----------

async function cmdLaunch(runId: string, args: string[]): Promise<void> {
  const existingFile = path.join(stateDirFor(runId), "state.json");
  if (fs.existsSync(existingFile)) {
    const prev = loadState(runId);
    const stillAlive = Object.values(prev.pids).some((p) => isPidAlive(p));
    if (stillAlive) {
      fail(`Run "${runId}" is already active. Run "cleanup --run-id ${runId}" first.`);
    }
  }

  let servicesRaw = "api,www,dashboard,browser";
  let migrate = false;
  let explicitApiPort: number | undefined;
  let explicitWwwPort: number | undefined;
  let explicitDashPort: number | undefined;
  let explicitCdpPort: number | undefined;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === "--services" && args[i + 1]) {
      servicesRaw = args[++i];
    } else if (a === "--with-worker") {
      servicesRaw += ",worker";
    } else if (a === "--migrate") {
      migrate = true;
    } else if (a === "--api-port" && args[i + 1]) {
      explicitApiPort = Number(args[++i]);
    } else if (a === "--www-port" && args[i + 1]) {
      explicitWwwPort = Number(args[++i]);
    } else if (a === "--dashboard-port" && args[i + 1]) {
      explicitDashPort = Number(args[++i]);
    } else if (a === "--cdp-port" && args[i + 1]) {
      explicitCdpPort = Number(args[++i]);
    } else {
      fail(`Unknown launch option: ${a}`);
    }
  }

  const validServices = new Set<ServiceName>(["api", "www", "dashboard", "browser", "worker"]);
  const services = Array.from(
    new Set(
      servicesRaw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  ) as ServiceName[];
  for (const s of services) {
    if (!validServices.has(s)) {
      fail(`Unknown service "${s}". Valid: api, www, dashboard, browser, worker.`);
    }
  }

  const env = loadRepoEnv();
  if (services.includes("worker") && !env.REDIS_URL) {
    fail("Cannot launch worker: REDIS_URL is not set in environment or .env/.env.local.");
  }

  if (services.includes("www")) {
    const lockFile = wwwLockPath();
    if (fs.existsSync(lockFile)) {
      const lock = JSON.parse(fs.readFileSync(lockFile, "utf8")) as { runId: string; pid: number };
      if (isPidAlive(lock.pid)) {
        fail(
          `Another verification run ("${lock.runId}", pid ${lock.pid}) is already running @cyberledger/www in this checkout (Next.js shares src/apps/www/.next). Clean it up first or run from a separate worktree.`,
        );
      }
      fs.rmSync(lockFile, { force: true });
    }
  }

  const stateDir = stateDirFor(runId);
  const evidenceDir = evidenceDirFor(runId);
  fs.rmSync(stateDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(stateDir, "logs"), { recursive: true });
  fs.mkdirSync(evidenceDir, { recursive: true });

  if (migrate) {
    if (!env.DATABASE_URL_UNPOOLED) {
      fail("Cannot run --migrate: DATABASE_URL_UNPOOLED is not set.");
    }
    const res = Bun.spawnSync(["bun", "--filter", "@cyberledger/api", "db:migrate"], {
      cwd: REPO_ROOT,
      env: { ...env, DATABASE_URL: env.DATABASE_URL_UNPOOLED },
      stdout: "pipe",
      stderr: "pipe",
    });
    if (res.exitCode !== 0) {
      fail(`Drizzle migration failed:\n${new TextDecoder().decode(res.stderr)}`);
    }
  }

  const state: RunState = {
    runId,
    repoRoot: REPO_ROOT,
    gitRev: getGitRev(),
    startedAt: new Date().toISOString(),
    stateDir,
    evidenceDir,
    services,
    ports: {},
    urls: {},
    pids: {},
  };

  try {
    if (services.includes("api")) {
      const port = await pickPort(4100, explicitApiPort);
      state.ports.api = port;
      state.urls.api = `http://127.0.0.1:${port}`;
    }
    if (services.includes("www")) {
      const port = await pickPort(3100, explicitWwwPort);
      state.ports.www = port;
      state.urls.www = `http://localhost:${port}`;
    }
    if (services.includes("dashboard")) {
      const port = await pickPort(5273, explicitDashPort);
      state.ports.dashboard = port;
      state.urls.dashboard = `http://localhost:${port}`;
    }
    if (services.includes("browser")) {
      const port = await pickPort(9322, explicitCdpPort);
      state.ports.cdp = port;
      state.urls.cdp = `http://127.0.0.1:${port}`;
    }

    if (services.includes("api") && state.ports.api) {
      const logFile = path.join(stateDir, "logs", "api.log");
      state.pids.api = spawnDetached(["bun", "src/main.ts"], {
        cwd: path.join(REPO_ROOT, "src/apps/api"),
        env: { ...env, PORT: String(state.ports.api), HOST: "127.0.0.1" },
        logFile,
      });
      await waitFor(
        "api",
        async () => {
          const r = await fetch(`${state.urls.api}/health`);
          if (!r.ok) return false;
          const body = (await r.json()) as { status?: string; database?: string; redis?: string };
          if (body.status !== "ok" || !body.database) return false;
          if (services.includes("worker") && body.redis !== "ok") return false;
          return true;
        },
        20_000,
        logFile,
        state.pids.api,
      );
    }

    if (services.includes("worker")) {
      const logFile = path.join(stateDir, "logs", "worker.log");
      state.pids.worker = spawnDetached(["bun", "src/worker.ts"], {
        cwd: path.join(REPO_ROOT, "src/apps/api"),
        env,
        logFile,
      });
      await waitFor(
        "worker",
        () =>
          Promise.resolve(
            fs.existsSync(logFile) &&
              fs
                .readFileSync(logFile, "utf8")
                .includes("CyberLedger ingest worker listening on queue"),
          ),
        15_000,
        logFile,
        state.pids.worker,
      );
    }

    if (services.includes("www") && state.ports.www) {
      const logFile = path.join(stateDir, "logs", "www.log");
      const dashUrl = state.urls.dashboard ?? "http://localhost:5173";
      state.pids.www = spawnDetached(
        ["bunx", "next", "dev", "--hostname", "localhost", "--port", String(state.ports.www)],
        {
          cwd: path.join(REPO_ROOT, "src/apps/www"),
          env: {
            ...env,
            PORT: String(state.ports.www),
            NEXT_PUBLIC_DASHBOARD_URL: dashUrl,
            NEXT_TELEMETRY_DISABLED: "1",
          },
          logFile,
        },
      );
      fs.writeFileSync(
        wwwLockPath(),
        JSON.stringify({ runId, pid: state.pids.www, port: state.ports.www }),
      );
      await waitFor(
        "www",
        async () => {
          const home = await fetch(`${state.urls.www}/`);
          if (home.status !== 200) return false;
          const me = await fetch(`${state.urls.www}/api/me`);
          return me.status === 401 || me.status === 200;
        },
        90_000,
        logFile,
        state.pids.www,
      );
    }

    if (services.includes("dashboard") && state.ports.dashboard) {
      const logFile = path.join(stateDir, "logs", "dashboard.log");
      const wwwUrl = state.urls.www ?? "http://localhost:3000";
      const apiUrl = state.ports.api
        ? `http://localhost:${state.ports.api}`
        : "http://localhost:4000";
      state.pids.dashboard = spawnDetached(
        [
          "bunx",
          "vite",
          "--host",
          "localhost",
          "--port",
          String(state.ports.dashboard),
          "--strictPort",
        ],
        {
          cwd: path.join(REPO_ROOT, "src/apps/dashboard"),
          env: { ...env, VITE_WWW_URL: wwwUrl, VITE_API_URL: apiUrl },
          logFile,
        },
      );
      await waitFor(
        "dashboard",
        async () => {
          const r = await fetch(`${state.urls.dashboard}/`);
          if (r.status !== 200) return false;
          const html = await r.text();
          return html.includes('id="root"');
        },
        20_000,
        logFile,
        state.pids.dashboard,
      );
    }

    if (services.includes("browser") && state.ports.cdp) {
      const chromeBin = findChromeBinary();
      const profileDir = path.join(stateDir, "chrome-profile");
      fs.mkdirSync(profileDir, { recursive: true });
      const logFile = path.join(stateDir, "logs", "browser.log");
      state.pids.browser = spawnDetached(
        [
          chromeBin,
          "--headless=new",
          "--no-sandbox",
          "--disable-gpu",
          "--disable-dev-shm-usage",
          "--no-first-run",
          "--no-default-browser-check",
          "--window-size=1440,900",
          "--remote-debugging-address=127.0.0.1",
          `--remote-debugging-port=${state.ports.cdp}`,
          `--user-data-dir=${profileDir}`,
          "about:blank",
        ],
        { cwd: stateDir, env, logFile },
      );
      await waitFor(
        "browser",
        async () => {
          const r = await fetch(`${state.urls.cdp}/json/version`);
          if (!r.ok) return false;
          const body = (await r.json()) as { webSocketDebuggerUrl?: string };
          return Boolean(body.webSocketDebuggerUrl);
        },
        30_000,
        logFile,
        state.pids.browser,
      );
    }

    saveState(state);
    process.stdout.write(`${JSON.stringify(state, null, 2)}\n`);
  } catch (err) {
    await stopPids(state.pids);
    if (services.includes("www") && fs.existsSync(wwwLockPath())) {
      const lock = JSON.parse(fs.readFileSync(wwwLockPath(), "utf8")) as { runId: string };
      if (lock.runId === runId) fs.rmSync(wwwLockPath(), { force: true });
    }
    fs.rmSync(stateDir, { recursive: true, force: true });
    throw err;
  }
}

async function cmdDoctor(runId: string): Promise<void> {
  const state = loadState(runId);
  const currentRev = getGitRev();
  const checks: Record<string, unknown> = {
    runId: state.runId,
    stateDir: state.stateDir,
    evidenceDir: state.evidenceDir,
    gitRev: { launched: state.gitRev, current: currentRev, match: state.gitRev === currentRev },
  };
  let healthy = state.gitRev === currentRev;

  for (const svc of state.services) {
    const pid = state.pids[svc];
    const alive = isPidAlive(pid);
    if (!alive) {
      checks[svc] = { ok: false, pid, error: "process is not running" };
      healthy = false;
      continue;
    }

    if (svc === "api" && state.urls.api) {
      try {
        const res = await fetch(`${state.urls.api}/health`);
        const body = (await res.json()) as Record<string, unknown>;
        const ok = res.ok && body.status === "ok";
        checks.api = { ok, pid, url: state.urls.api, health: body };
        if (!ok) healthy = false;
      } catch (e) {
        checks.api = { ok: false, pid, url: state.urls.api, error: String(e) };
        healthy = false;
      }
    } else if (svc === "www" && state.urls.www) {
      try {
        const dashOrigin = state.urls.dashboard ?? "http://localhost:5173";
        const res = await fetch(`${state.urls.www}/api/me`, {
          headers: { Origin: dashOrigin },
        });
        const acao = res.headers.get("access-control-allow-origin");
        const ok = (res.status === 401 || res.status === 200) && acao === dashOrigin;
        checks.www = {
          ok,
          pid,
          url: state.urls.www,
          meStatus: res.status,
          corsAllowOrigin: acao,
          expectedCorsOrigin: dashOrigin,
        };
        if (!ok) healthy = false;
      } catch (e) {
        checks.www = { ok: false, pid, url: state.urls.www, error: String(e) };
        healthy = false;
      }
    } else if (svc === "dashboard" && state.urls.dashboard) {
      try {
        const res = await fetch(`${state.urls.dashboard}/`);
        const ok = res.status === 200;
        checks.dashboard = { ok, pid, url: state.urls.dashboard, status: res.status };
        if (!ok) healthy = false;
      } catch (e) {
        checks.dashboard = { ok: false, pid, url: state.urls.dashboard, error: String(e) };
        healthy = false;
      }
    } else if (svc === "browser" && state.urls.cdp) {
      try {
        const ver = (await (await fetch(`${state.urls.cdp}/json/version`)).json()) as {
          Browser?: string;
        };
        const list = (await (await fetch(`${state.urls.cdp}/json/list`)).json()) as CdpTarget[];
        const ok = Boolean(ver.Browser);
        checks.browser = {
          ok,
          pid,
          url: state.urls.cdp,
          browser: ver.Browser,
          pages: list.filter((t) => t.type === "page").length,
        };
        if (!ok) healthy = false;
      } catch (e) {
        checks.browser = { ok: false, pid, url: state.urls.cdp, error: String(e) };
        healthy = false;
      }
    } else if (svc === "worker") {
      checks.worker = { ok: true, pid };
    }
  }

  process.stdout.write(`${JSON.stringify({ healthy, checks }, null, 2)}\n`);
  if (!healthy) process.exit(1);
}

async function cmdBrowser(runId: string, args: string[]): Promise<void> {
  const state = loadState(runId);
  const action = args[0];
  if (!action) {
    fail(
      "Missing browser action. Supported: goto, wait-text, wait-url, click, fill, select, press, snapshot, screenshot, eval.",
    );
  }

  const client = await connectActivePage(state);
  try {
    if (action === "goto") {
      const rawUrl = args[1];
      if (!rawUrl) fail("Usage: browser goto <url>");
      const url = rawUrl
        .replace(/^www:/, `${state.urls.www ?? ""}`)
        .replace(/^dashboard:/, `${state.urls.dashboard ?? ""}`)
        .replace(/^api:/, `${state.urls.api ?? ""}`);
      await client.send("Page.navigate", { url });
      const deadline = Date.now() + 45_000;
      while (Date.now() < deadline) {
        const ready = await evalInPage<string>(client, "document.readyState");
        if (ready === "complete") break;
        await Bun.sleep(150);
      }
      await Bun.sleep(300);
      const info = await evalInPage<{ url: string; title: string }>(
        client,
        "({ url: window.location.href, title: document.title })",
      );
      process.stdout.write(`${JSON.stringify(info, null, 2)}\n`);
    } else if (action === "wait-text") {
      const needle = args[1];
      if (!needle) fail("Usage: browser wait-text <text> [--timeout <ms>]");
      let timeoutMs = 15_000;
      for (let i = 2; i < args.length; i += 1) {
        if (args[i] === "--timeout" && args[i + 1]) timeoutMs = Number(args[++i]);
      }
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const found = await evalInPage<boolean>(
          client,
          `(document.body?.innerText || "").includes(${JSON.stringify(needle)})`,
        );
        if (found) {
          process.stdout.write(`${JSON.stringify({ found: true, text: needle })}\n`);
          return;
        }
        await Bun.sleep(200);
      }
      const current = await evalInPage<{ url: string; snippet: string }>(
        client,
        "({ url: location.href, snippet: (document.body?.innerText || '').slice(0, 400) })",
      );
      fail(
        `Timed out waiting for text ${JSON.stringify(needle)} on ${current.url}.\nVisible text snippet:\n${current.snippet}`,
      );
    } else if (action === "wait-url") {
      const needle = args[1];
      if (!needle) fail("Usage: browser wait-url <substring> [--timeout <ms>]");
      let timeoutMs = 15_000;
      for (let i = 2; i < args.length; i += 1) {
        if (args[i] === "--timeout" && args[i + 1]) timeoutMs = Number(args[++i]);
      }
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const href = await evalInPage<string>(client, "window.location.href");
        if (href.includes(needle)) {
          process.stdout.write(`${JSON.stringify({ matched: true, url: href })}\n`);
          return;
        }
        await Bun.sleep(200);
      }
      const href = await evalInPage<string>(client, "window.location.href");
      fail(`Timed out waiting for URL containing "${needle}". Current URL: ${href}`);
    } else if (action === "click") {
      let role: string | undefined;
      let name: string | undefined;
      let text: string | undefined;
      let selector: string | undefined;
      let index = 0;
      for (let i = 1; i < args.length; i += 1) {
        if (args[i] === "--role" && args[i + 1]) role = args[++i];
        else if (args[i] === "--name" && args[i + 1]) name = args[++i];
        else if (args[i] === "--text" && args[i + 1]) text = args[++i];
        else if (args[i] === "--selector" && args[i + 1]) selector = args[++i];
        else if (args[i] === "--index" && args[i + 1]) index = Number(args[++i]);
        else fail(`Unknown click option: ${args[i]}`);
      }
      const locate = buildLocateElementJs({ role, name, text, selector, index });
      const rect = await evalInPage<{ x: number; y: number; tag: string; label: string } | null>(
        client,
        `(() => {
          const el = ${locate};
          if (!el) return null;
          el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
          const r = el.getBoundingClientRect();
          return { x: r.left + r.width / 2, y: r.top + r.height / 2, tag: el.tagName, label: (el.getAttribute("aria-label") || el.innerText || "").trim().slice(0, 80) };
        })()`,
      );
      if (!rect) {
        fail(
          `Element not found for click: ${JSON.stringify({ role, name, text, selector, index })}`,
        );
      }
      await client.send("Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: rect.x,
        y: rect.y,
      });
      await client.send("Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: rect.x,
        y: rect.y,
        button: "left",
        clickCount: 1,
      });
      await client.send("Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: rect.x,
        y: rect.y,
        button: "left",
        clickCount: 1,
      });
      await Bun.sleep(250);
      const url = await evalInPage<string>(client, "window.location.href");
      process.stdout.write(`${JSON.stringify({ clicked: rect.label || rect.tag, url })}\n`);
    } else if (action === "fill") {
      let role: string | undefined;
      let name: string | undefined;
      let label: string | undefined;
      let selector: string | undefined;
      let value: string | undefined;
      let index = 0;
      for (let i = 1; i < args.length; i += 1) {
        if (args[i] === "--role" && args[i + 1]) role = args[++i];
        else if (args[i] === "--name" && args[i + 1]) name = args[++i];
        else if (args[i] === "--label" && args[i + 1]) label = args[++i];
        else if (args[i] === "--selector" && args[i + 1]) selector = args[++i];
        else if (args[i] === "--value" && args[i + 1] !== undefined) value = args[++i];
        else if (args[i] === "--index" && args[i + 1]) index = Number(args[++i]);
        else fail(`Unknown fill option: ${args[i]}`);
      }
      if (value === undefined) fail("Usage: browser fill --name <name> --value <value>");
      const locate = buildLocateElementJs({ role, name, label, selector, index });
      const ok = await evalInPage<boolean>(
        client,
        `(() => {
          const el = ${locate};
          if (!el) return false;
          el.scrollIntoView({ block: "center", behavior: "instant" });
          el.focus();
          const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
          const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
          if (setter) setter.call(el, ${JSON.stringify(value)});
          else el.value = ${JSON.stringify(value)};
          el.dispatchEvent(new Event("input", { bubbles: true }));
          el.dispatchEvent(new Event("change", { bubbles: true }));
          return true;
        })()`,
      );
      if (!ok) {
        fail(`Input not found for fill: ${JSON.stringify({ role, name, label, selector, index })}`);
      }
      process.stdout.write(`${JSON.stringify({ filled: name ?? label ?? selector ?? role })}\n`);
    } else if (action === "select") {
      let role: string | undefined = "combobox";
      let name: string | undefined;
      let selector: string | undefined;
      let value: string | undefined;
      for (let i = 1; i < args.length; i += 1) {
        if (args[i] === "--role" && args[i + 1]) role = args[++i];
        else if (args[i] === "--name" && args[i + 1]) name = args[++i];
        else if (args[i] === "--selector" && args[i + 1]) selector = args[++i];
        else if (args[i] === "--value" && args[i + 1] !== undefined) value = args[++i];
        else fail(`Unknown select option: ${args[i]}`);
      }
      if (value === undefined) fail("Usage: browser select --name <name> --value <value>");
      const locate = buildLocateElementJs({ role, name, selector, index: 0 });
      const ok = await evalInPage<boolean>(
        client,
        `(() => {
          const el = ${locate};
          if (!el || el.tagName !== "SELECT") return false;
          const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
          if (setter) setter.call(el, ${JSON.stringify(value)});
          else el.value = ${JSON.stringify(value)};
          el.dispatchEvent(new Event("change", { bubbles: true }));
          return true;
        })()`,
      );
      if (!ok) fail(`Select element not found: ${JSON.stringify({ role, name, selector })}`);
      process.stdout.write(`${JSON.stringify({ selected: value, name: name ?? selector })}\n`);
    } else if (action === "press") {
      let key: string | undefined;
      for (let i = 1; i < args.length; i += 1) {
        if (args[i] === "--key" && args[i + 1]) key = args[++i];
        else fail(`Unknown press option: ${args[i]}`);
      }
      if (!key) fail("Usage: browser press --key <key>");
      await client.send("Input.dispatchKeyEvent", { type: "keyDown", key });
      await client.send("Input.dispatchKeyEvent", { type: "keyUp", key });
      await Bun.sleep(150);
      process.stdout.write(`${JSON.stringify({ pressed: key })}\n`);
    } else if (action === "snapshot") {
      let outPath: string | undefined;
      for (let i = 1; i < args.length; i += 1) {
        if (args[i] === "--path" && args[i + 1]) outPath = args[++i];
        else fail(`Unknown snapshot option: ${args[i]}`);
      }
      const meta = await evalInPage<{ url: string; title: string }>(
        client,
        "({ url: window.location.href, title: document.title })",
      );
      const ax = await client.send<{
        nodes?: Array<{
          ignored?: boolean;
          role?: { value?: string };
          name?: { value?: string };
          value?: { value?: string };
          properties?: Array<{ name: string; value?: { value?: unknown } }>;
        }>;
      }>("Accessibility.getFullAXTree");
      const lines: string[] = [
        `URL: ${meta.url}`,
        `Title: ${meta.title}`,
        `CapturedAt: ${new Date().toISOString()}`,
        "---",
      ];
      for (const node of ax.nodes ?? []) {
        if (node.ignored) continue;
        const role = node.role?.value ?? "";
        if (!role || role === "none" || role === "generic" || role === "InlineTextBox") continue;
        const name = (node.name?.value ?? "").replace(/\s+/g, " ").trim();
        const val = node.value?.value ? ` value=${JSON.stringify(node.value.value)}` : "";
        const flags = (node.properties ?? [])
          .filter((p) =>
            [
              "checked",
              "selected",
              "pressed",
              "expanded",
              "disabled",
              "invalid",
              "current",
            ].includes(p.name),
          )
          .map((p) => `${p.name}=${String(p.value?.value)}`)
          .join(" ");
        if (!name && !val && !flags && role === "StaticText") continue;
        lines.push(
          `${role}${name ? ` ${JSON.stringify(name)}` : ""}${val}${flags ? ` [${flags}]` : ""}`,
        );
      }
      const text = `${lines.join("\n")}\n`;
      if (outPath) {
        const dest = resolveEvidencePath(state, outPath);
        fs.writeFileSync(dest, text);
        process.stdout.write(
          `${JSON.stringify({ path: dest, lines: lines.length, url: meta.url })}\n`,
        );
      } else {
        process.stdout.write(text);
      }
    } else if (action === "screenshot") {
      let outPath: string | undefined;
      let fullPage = false;
      for (let i = 1; i < args.length; i += 1) {
        if (args[i] === "--path" && args[i + 1]) outPath = args[++i];
        else if (args[i] === "--full-page") fullPage = true;
        else fail(`Unknown screenshot option: ${args[i]}`);
      }
      if (!outPath) fail("Usage: browser screenshot --path <file> [--full-page]");
      const res = await client.send<{ data: string }>("Page.captureScreenshot", {
        format: "png",
        captureBeyondViewport: fullPage,
      });
      const dest = resolveEvidencePath(state, outPath);
      fs.writeFileSync(dest, Buffer.from(res.data, "base64"));
      process.stdout.write(`${JSON.stringify({ path: dest, bytes: fs.statSync(dest).size })}\n`);
    } else if (action === "eval") {
      const expr = args.slice(1).join(" ");
      if (!expr) fail("Usage: browser eval <js-expression>");
      const value = await evalInPage<unknown>(client, expr);
      process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
    } else {
      fail(`Unknown browser action: ${action}`);
    }
  } finally {
    client.close();
  }
}

async function cmdHttp(runId: string, args: string[]): Promise<void> {
  const state = loadState(runId);
  const method = args[0]?.toUpperCase();
  const target = args[1];
  if (!method || !target) {
    fail(
      "Usage: http <METHOD> <path-or-url> [--service api|www] [--header 'K: V'] [--json '<body'>] [--save <file>]",
    );
  }
  let service: "api" | "www" = "api";
  const headers: Record<string, string> = {};
  let jsonBody: string | undefined;
  let savePath: string | undefined;
  for (let i = 2; i < args.length; i += 1) {
    if (args[i] === "--service" && args[i + 1]) {
      const s = args[++i];
      if (s !== "api" && s !== "www") fail(`Invalid --service "${s}": expected api or www.`);
      service = s;
    } else if (args[i] === "--header" && args[i + 1]) {
      const raw = args[++i];
      const idx = raw.indexOf(":");
      if (idx <= 0) fail(`Invalid header "${raw}": expected "Key: Value".`);
      headers[raw.slice(0, idx).trim()] = raw.slice(idx + 1).trim();
    } else if (args[i] === "--json" && args[i + 1] !== undefined) {
      jsonBody = args[++i];
      headers["Content-Type"] ??= "application/json";
    } else if (args[i] === "--save" && args[i + 1]) {
      savePath = args[++i];
    } else {
      fail(`Unknown http option: ${args[i]}`);
    }
  }

  const base = state.urls[service];
  if (!target.startsWith("http://") && !target.startsWith("https://") && !base) {
    fail(`Service "${service}" was not launched in run "${runId}".`);
  }
  const url = target.startsWith("http")
    ? target
    : `${base}${target.startsWith("/") ? "" : "/"}${target}`;
  const res = await fetch(url, { method, headers, body: jsonBody });
  const text = await res.text();
  let parsedBody: unknown = text;
  try {
    parsedBody = JSON.parse(text);
  } catch {
    // Keep plain text.
  }

  const redactedHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    redactedHeaders[k] =
      lower === "authorization" || lower === "x-api-key" || lower === "cookie" ? "<redacted>" : v;
  }

  const record = {
    capturedAt: new Date().toISOString(),
    request: { method, url, headers: redactedHeaders },
    response: {
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: parsedBody,
    },
  };

  if (savePath) {
    const dest = resolveEvidencePath(state, savePath);
    fs.writeFileSync(dest, `${JSON.stringify(record, null, 2)}\n`);
  }
  process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
}

function cmdCli(runId: string, args: string[]): void {
  let savePath: string | undefined;
  const sep = args.indexOf("--");
  const flagSlice = sep === -1 ? [] : args.slice(0, sep);
  const cmd = sep === -1 ? args : args.slice(sep + 1);
  for (let i = 0; i < flagSlice.length; i += 1) {
    if (flagSlice[i] === "--save" && flagSlice[i + 1]) {
      savePath = flagSlice[++i];
    } else {
      fail(`Unknown cli option: ${flagSlice[i]}`);
    }
  }
  if (cmd.length === 0) {
    fail("Usage: cli [--save <file>] -- <command...>");
  }

  const proc = Bun.spawnSync(cmd, {
    cwd: REPO_ROOT,
    env: loadRepoEnv(),
    stdout: "pipe",
    stderr: "pipe",
  });
  const stdout = new TextDecoder().decode(proc.stdout);
  const stderr = new TextDecoder().decode(proc.stderr);
  const record = {
    capturedAt: new Date().toISOString(),
    command: cmd,
    exitCode: proc.exitCode,
    stdout,
    stderr,
  };
  if (savePath) {
    const state = loadState(runId);
    const dest = resolveEvidencePath(state, savePath);
    fs.writeFileSync(dest, `${JSON.stringify(record, null, 2)}\n`);
  }
  process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
  if (proc.exitCode !== 0) process.exit(proc.exitCode);
}

async function cmdDbQuery(runId: string, args: string[]): Promise<void> {
  const queryText = args[0];
  if (!queryText) {
    fail("Usage: db-query <read-only-sql> [--params '<json-array>'] [--save <file>]");
  }
  let params: unknown[] = [];
  let savePath: string | undefined;
  for (let i = 1; i < args.length; i += 1) {
    if (args[i] === "--params" && args[i + 1]) {
      params = JSON.parse(args[++i]) as unknown[];
    } else if (args[i] === "--save" && args[i + 1]) {
      savePath = args[++i];
    } else {
      fail(`Unknown db-query option: ${args[i]}`);
    }
  }

  const env = loadRepoEnv();
  if (!env.DATABASE_URL) {
    fail("DATABASE_URL is not set.");
  }

  const apiRequire = createRequire(path.join(REPO_ROOT, "src/apps/api/package.json"));
  const { Pool } = apiRequire("pg") as {
    Pool: new (opts: Record<string, unknown>) => {
      connect: () => Promise<{
        query: (sql: string, values?: unknown[]) => Promise<{ rows: unknown[]; rowCount: number }>;
        release: () => void;
      }>;
      end: () => Promise<void>;
    };
  };

  const pool = new Pool({ connectionString: env.DATABASE_URL, connectionTimeoutMillis: 10_000 });
  const client = await pool.connect();
  try {
    await client.query("BEGIN TRANSACTION READ ONLY");
    const result = await client.query(queryText, params);
    await client.query("COMMIT");
    const record = {
      capturedAt: new Date().toISOString(),
      rowCount: result.rowCount,
      rows: result.rows,
    };
    if (savePath) {
      const state = loadState(runId);
      const dest = resolveEvidencePath(state, savePath);
      fs.writeFileSync(dest, `${JSON.stringify(record, null, 2)}\n`);
    }
    process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
    await pool.end();
  }
}

async function cmdCleanup(runId: string): Promise<void> {
  const dir = stateDirFor(runId);
  const stateFile = path.join(dir, "state.json");
  const evidenceDir = evidenceDirFor(runId);

  if (fs.existsSync(stateFile)) {
    const state = JSON.parse(fs.readFileSync(stateFile, "utf8")) as RunState;
    await stopPids(state.pids);
    const lockFile = wwwLockPath();
    if (fs.existsSync(lockFile)) {
      try {
        const lock = JSON.parse(fs.readFileSync(lockFile, "utf8")) as { runId: string };
        if (lock.runId === runId) fs.rmSync(lockFile, { force: true });
      } catch {
        // Ignore malformed lock file.
      }
    }
  }

  fs.rmSync(dir, { recursive: true, force: true });

  const evidenceExists = fs.existsSync(evidenceDir);
  const evidenceFiles = evidenceExists ? countFiles(evidenceDir) : 0;
  process.stdout.write(
    `${JSON.stringify(
      {
        cleanedRunId: runId,
        removedStateDir: dir,
        preservedEvidenceDir: evidenceDir,
        evidenceExists,
        evidenceFiles,
      },
      null,
      2,
    )}\n`,
  );
}

function countFiles(dir: string): number {
  let count = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) count += countFiles(full);
    else count += 1;
  }
  return count;
}

async function main(): Promise<void> {
  const { runId, rest } = getRunId(process.argv.slice(2));
  const sub = rest[0];
  const subArgs = rest.slice(1);

  switch (sub) {
    case "launch":
      await cmdLaunch(runId, subArgs);
      break;
    case "doctor":
      await cmdDoctor(runId);
      break;
    case "browser":
      await cmdBrowser(runId, subArgs);
      break;
    case "http":
      await cmdHttp(runId, subArgs);
      break;
    case "cli":
      cmdCli(runId, subArgs);
      break;
    case "db-query":
      await cmdDbQuery(runId, subArgs);
      break;
    case "cleanup":
      await cmdCleanup(runId);
      break;
    default:
      console.error(
        [
          "Usage: control-cyberledger [--run-id <id>] <command>",
          "Commands:",
          "  launch    [--services api,www,dashboard,browser[,worker]] [--migrate] [--api-port N] [--www-port N] [--dashboard-port N] [--cdp-port N]",
          "  doctor",
          "  browser   goto | wait-text | wait-url | click | fill | select | press | snapshot | screenshot | eval",
          "  http      <METHOD> <path-or-url> [--service api|www] [--header 'K: V'] [--json '<body'>] [--save <file>]",
          "  cli       [--save <file>] -- <command...>",
          "  db-query  <read-only-sql> [--params '<json>'] [--save <file>]",
          "  cleanup",
        ].join("\n"),
      );
      process.exit(1);
  }
}

void main().catch((err: unknown) => {
  fail(err instanceof Error ? err.message : String(err));
});

#!/usr/bin/env node
import { spawn } from "node:child_process";
import { once } from "node:events";

import { defaultConfigDir } from "./config.js";
import { type CliDeps, nodeHostname, nodeOsInfo } from "./context.js";
import { run } from "./program.js";

function openBrowser(url: string): Promise<boolean> {
  const [command, args] =
    process.platform === "darwin"
      ? ["open", [url]]
      : process.platform === "win32"
        ? ["cmd", ["/c", "start", '""', url]]
        : ["xdg-open", [url]];
  return new Promise((resolve) => {
    try {
      const child = spawn(command, args, { stdio: "ignore", detached: true });
      child.on("error", () => resolve(false));
      child.unref();
      resolve(true);
    } catch {
      resolve(false);
    }
  });
}

// A closed pipe (`... --out - | head`) is a normal way to stop reading; exit quietly.
process.stdout.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code === "EPIPE") process.exit(0);
  throw error;
});

const deps: CliDeps = {
  fetch: (input, init) => globalThis.fetch(input, init),
  env: process.env,
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  drainStdout: async () => {
    if (process.stdout.writableNeedDrain) await once(process.stdout, "drain");
  },
  configDir: defaultConfigDir(process.env),
  isTTY: Boolean(process.stdout.isTTY && process.stdin.isTTY),
  stderrIsTTY: Boolean(process.stderr.isTTY),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  now: () => Date.now(),
  openBrowser,
  hostname: nodeHostname,
  osInfo: nodeOsInfo,
};

process.exitCode = await run(process.argv.slice(2), deps);

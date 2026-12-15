import "reflect-metadata";
import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";

import type { Type } from "@nestjs/common";

import { AppModule } from "./app.module.js";
import { AuthModule } from "./auth/auth.module.js";
import { RealtimeGatewayService } from "./realtime/realtime.gateway.js";
import { TelemetryResetService } from "./telemetry-reset/telemetry-reset.service.js";
import { WorkerModule } from "./worker.module.js";

type ProviderToken = Type<unknown> | string | symbol;
type DynamicModuleLike = {
  module?: Type<unknown>;
  imports?: Array<Type<unknown> | DynamicModuleLike>;
  providers?: Array<ProviderToken | { provide: ProviderToken; useClass?: Type<unknown> }>;
  exports?: Array<ProviderToken | Type<unknown>>;
  controllers?: Type<unknown>[];
};

function isConstructor(value: unknown): value is Type<unknown> {
  return typeof value === "function";
}

function isDynamicModule(value: unknown): value is DynamicModuleLike {
  return typeof value === "object" && value !== null && "module" in value;
}

function getMetadataArray<T>(key: string, target: Type<unknown>): T[] {
  return (Reflect.getMetadata(key, target) as T[] | undefined) ?? [];
}

function collectModuleExports(
  mod: Type<unknown> | DynamicModuleLike,
  visited = new Set<Type<unknown>>(),
): Set<ProviderToken> {
  const tokens = new Set<ProviderToken>();
  const modClass = isDynamicModule(mod) ? mod.module : mod;
  if (!modClass || visited.has(modClass)) {
    return tokens;
  }
  visited.add(modClass);

  const staticExports = getMetadataArray<ProviderToken | DynamicModuleLike>("exports", modClass);
  const dynamicExports = isDynamicModule(mod) ? (mod.exports ?? []) : [];

  for (const exp of [...staticExports, ...dynamicExports]) {
    if (isConstructor(exp) && Reflect.hasMetadata("providers", exp)) {
      for (const nested of collectModuleExports(exp, visited)) {
        tokens.add(nested);
      }
    } else if (isDynamicModule(exp)) {
      for (const nested of collectModuleExports(exp, visited)) {
        tokens.add(nested);
      }
    } else {
      tokens.add(exp);
    }
  }

  return tokens;
}

function collectGlobalExports(
  root: Type<unknown>,
  visited = new Set<Type<unknown>>(),
  globals = new Set<ProviderToken>(),
): Set<ProviderToken> {
  if (visited.has(root)) {
    return globals;
  }
  visited.add(root);

  if (Reflect.getMetadata("__module:global__", root)) {
    for (const token of collectModuleExports(root)) {
      globals.add(token);
    }
  }

  const imports = getMetadataArray<Type<unknown> | DynamicModuleLike>("imports", root);
  for (const imp of imports) {
    const modClass = isDynamicModule(imp) ? imp.module : imp;
    if (modClass) {
      collectGlobalExports(modClass, visited, globals);
    }
  }

  return globals;
}

function collectAllModules(
  root: Type<unknown>,
  visited = new Set<Type<unknown>>(),
): Set<Type<unknown>> {
  if (visited.has(root)) {
    return visited;
  }
  visited.add(root);

  const imports = getMetadataArray<Type<unknown> | DynamicModuleLike>("imports", root);
  for (const imp of imports) {
    const modClass = isDynamicModule(imp) ? imp.module : imp;
    if (modClass) {
      collectAllModules(modClass, visited);
    }
  }
  return visited;
}

function verifyModuleContainerWiring(root: Type<unknown>, externalTokens: Set<ProviderToken>) {
  const globalExports = collectGlobalExports(root);
  const modules = collectAllModules(root);

  for (const mod of modules) {
    // Skip third-party modules (e.g. LoggerModule, ThrottlerModule) whose internal DI is library-managed.
    if (mod.name === "LoggerModule" || mod.name === "ThrottlerModule") {
      continue;
    }

    const available = new Set<ProviderToken>([...globalExports, ...externalTokens]);
    const providers = getMetadataArray<
      ProviderToken | { provide: ProviderToken; useClass?: Type<unknown> }
    >("providers", mod);
    const controllers = getMetadataArray<Type<unknown>>("controllers", mod);
    const imports = getMetadataArray<Type<unknown> | DynamicModuleLike>("imports", mod);

    for (const imp of imports) {
      for (const token of collectModuleExports(imp)) {
        available.add(token);
      }
    }

    const classesToCheck: Type<unknown>[] = [...controllers];
    for (const provider of providers) {
      if (isConstructor(provider)) {
        available.add(provider);
        classesToCheck.push(provider);
      } else if (typeof provider === "object" && provider !== null && "provide" in provider) {
        available.add(provider.provide);
        if (provider.useClass) {
          classesToCheck.push(provider.useClass);
        }
      }
    }

    for (const cls of classesToCheck) {
      // ThrottlerGuard is provided by ThrottlerModule internals.
      if (cls.name === "ThrottlerGuard") {
        continue;
      }
      const paramTypes = getMetadataArray<ProviderToken>("design:paramtypes", cls);
      const optionalIndices = new Set<number>(
        (
          (Reflect.getMetadata("optional:paramtypes", cls) as Array<number | string> | undefined) ??
          []
        ).map(Number),
      );

      for (let index = 0; index < paramTypes.length; index += 1) {
        if (optionalIndices.has(index)) {
          continue;
        }
        const dep = paramTypes[index];
        expect(dep).toBeDefined();
        if (dep) {
          expect(available.has(dep)).toBe(true);
        }
      }
    }
  }
}

describe("NestJS DI module wiring (AppModule & WorkerModule)", () => {
  it("resolves every required provider and controller dependency in AppModule", () => {
    verifyModuleContainerWiring(AppModule, new Set());
  });

  it("resolves every required provider dependency in WorkerModule without pulling HTTP/WebSocket/Auth providers", () => {
    verifyModuleContainerWiring(WorkerModule, new Set());

    const workerModules = collectAllModules(WorkerModule);
    expect(workerModules.has(AuthModule)).toBe(false);

    for (const mod of workerModules) {
      const controllers = getMetadataArray<Type<unknown>>("controllers", mod);
      expect(controllers).toHaveLength(0);

      const providers = getMetadataArray<unknown>("providers", mod);
      expect(providers).not.toContain(RealtimeGatewayService);
      expect(providers).not.toContain(TelemetryResetService);
    }
  });

  it("packages all @cyberledger/contracts runtime assets in Dockerfile and keeps install.ps1 PyPI-only", () => {
    const repoRoot = path.resolve(import.meta.dir, "../../../..");
    const dockerfile = readFileSync(path.join(repoRoot, "src/apps/api/Dockerfile"), "utf8");
    expect(dockerfile).toContain("src/packages/contracts/package.json");
    expect(dockerfile).toContain("src/packages/contracts/node_modules");
    expect(dockerfile).toContain("src/packages/contracts/dist");
    expect(dockerfile).toContain("src/packages/contracts/src");

    const installPs1 = readFileSync(path.join(repoRoot, "src/apps/www/public/install.ps1"), "utf8");
    expect(installPs1).not.toContain("archive/refs/heads");
    expect(installPs1).toContain("-m cyberledger_agent --env-file");
    expect(installPs1).toContain('-notlike "*WindowsApps*"');
  });
});

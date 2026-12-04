import { memo, useEffect, useState } from "react";

import type { ApiOrganizationSettings, CustomFieldMappings, NoiseFilterRules } from "@/lib/types";

interface SettingsPanelProps {
  settings: ApiOrganizationSettings | null;
  canManageOrg: boolean;
  onSaveSettings: (patch: {
    auto_block_enabled?: boolean;
    auto_block_threshold?: number;
    default_block_duration_min?: number;
    noise_filter_enabled?: boolean;
    noise_filter_rules?: NoiseFilterRules;
    custom_field_mappings?: CustomFieldMappings;
  }) => Promise<boolean>;
  onResetTelemetry: () => Promise<boolean>;
}

function splitList(raw: string): string[] {
  return raw
    .split(/[,\n]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export const SettingsPanel = memo(function SettingsPanel({
  settings,
  canManageOrg,
  onSaveSettings,
  onResetTelemetry,
}: SettingsPanelProps) {
  const [autoBlockEnabled, setAutoBlockEnabled] = useState(true);
  const [autoBlockThreshold, setAutoBlockThreshold] = useState(90);
  const [defaultDurationMin, setDefaultDurationMin] = useState(60);
  const [noiseFilterEnabled, setNoiseFilterEnabled] = useState(true);
  const [ignorePathsText, setIgnorePathsText] = useState("");
  const [ignoreExtText, setIgnoreExtText] = useState("");
  const [dropLevelsText, setDropLevelsText] = useState("");
  const [mappingsJson, setMappingsJson] = useState("{}");
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setAutoBlockEnabled(settings.autoBlockEnabled);
    setAutoBlockThreshold(settings.autoBlockThreshold);
    setDefaultDurationMin(settings.defaultBlockDurationMin);
    setNoiseFilterEnabled(settings.noiseFilterEnabled);
    setIgnorePathsText((settings.noiseFilterRules.ignorePaths ?? []).join(", "));
    setIgnoreExtText((settings.noiseFilterRules.ignoreExtensions ?? []).join(", "));
    setDropLevelsText((settings.noiseFilterRules.dropLevels ?? []).join(", "));
    setMappingsJson(JSON.stringify(settings.customFieldMappings ?? {}, null, 2));
    setJsonError(null);
  }, [settings]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManageOrg || saving) return;

    let parsedMappings: CustomFieldMappings;
    try {
      const candidate: unknown = JSON.parse(mappingsJson.trim() || "{}");
      if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
        setJsonError("Custom field mappings must be a JSON object.");
        return;
      }
      parsedMappings = candidate;
      setJsonError(null);
    } catch {
      setJsonError("Invalid JSON in custom field mappings.");
      return;
    }

    const noiseRules: NoiseFilterRules = {};
    const paths = splitList(ignorePathsText);
    const extensions = splitList(ignoreExtText);
    const levels = splitList(dropLevelsText);
    if (paths.length > 0) noiseRules.ignorePaths = paths;
    if (extensions.length > 0) noiseRules.ignoreExtensions = extensions;
    if (levels.length > 0) noiseRules.dropLevels = levels;

    setSaving(true);
    try {
      await onSaveSettings({
        auto_block_enabled: autoBlockEnabled,
        auto_block_threshold: autoBlockThreshold,
        default_block_duration_min: defaultDurationMin,
        noise_filter_enabled: noiseFilterEnabled,
        noise_filter_rules: noiseRules,
        custom_field_mappings: parsedMappings,
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <form
      onSubmit={(e) => void handleSubmit(e)}
      className="border-line bg-panel flex min-w-0 flex-col gap-5 rounded-lg border p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-ink text-[14px] font-semibold tracking-[-0.015em]">
            Organization SIEM &amp; SOAR policy
          </h2>
          <p className="text-ink-muted mt-0.5 text-[12px]">
            Changes persist to <code className="font-mono">organization_settings</code> and apply to
            the next ingested batch immediately.
          </p>
        </div>
        {!canManageOrg ? (
          <span className="border-line bg-well text-ink-muted rounded border px-2 py-0.5 font-mono text-[10.5px]">
            Read-only (owner/admin required)
          </span>
        ) : null}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="border-line bg-well/50 flex flex-col gap-3 rounded-md border p-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-ink text-[13px] font-medium">Autonomous SOAR blocking</div>
              <div className="text-ink-muted text-[11.5px]">
                Automatically drop attacker IPs that exceed the risk score threshold.
              </div>
            </div>
            <input
              type="checkbox"
              aria-label="Enable automatic SOAR blocking"
              disabled={!canManageOrg}
              checked={autoBlockEnabled}
              onChange={(e) => setAutoBlockEnabled(e.target.checked)}
              className="accent-accent h-4 w-4 cursor-pointer disabled:cursor-not-allowed"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="autoBlockThreshold"
                className="text-ink-secondary block text-[11.5px] font-medium"
              >
                Auto-block risk threshold (1–100)
              </label>
              <input
                id="autoBlockThreshold"
                type="number"
                min={1}
                max={100}
                disabled={!canManageOrg}
                value={autoBlockThreshold}
                onChange={(e) => setAutoBlockThreshold(Number(e.target.value))}
                className="border-line bg-canvas text-ink focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
              />
            </div>

            <div>
              <label
                htmlFor="defaultBlockDurationMin"
                className="text-ink-secondary block text-[11.5px] font-medium"
              >
                Default block TTL (minutes)
              </label>
              <input
                id="defaultBlockDurationMin"
                type="number"
                min={1}
                max={43200}
                disabled={!canManageOrg}
                value={defaultDurationMin}
                onChange={(e) => setDefaultDurationMin(Number(e.target.value))}
                className="border-line bg-canvas text-ink focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
              />
            </div>
          </div>
        </div>

        <div className="border-line bg-well/50 flex flex-col gap-3 rounded-md border p-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-ink text-[13px] font-medium">Ingestion noise filter</div>
              <div className="text-ink-muted text-[11.5px]">
                Drops benign health checks, static assets, and debug app logs before correlation.
              </div>
            </div>
            <input
              type="checkbox"
              aria-label="Enable ingestion noise filter"
              disabled={!canManageOrg}
              checked={noiseFilterEnabled}
              onChange={(e) => setNoiseFilterEnabled(e.target.checked)}
              className="accent-accent h-4 w-4 cursor-pointer disabled:cursor-not-allowed"
            />
          </div>

          <div>
            <label
              htmlFor="ignorePaths"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              Ignored paths (comma-separated, leave blank for defaults)
            </label>
            <input
              id="ignorePaths"
              type="text"
              disabled={!canManageOrg}
              value={ignorePathsText}
              onChange={(e) => setIgnorePathsText(e.target.value)}
              placeholder="/health, /healthz, /metrics"
              className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="ignoreExtensions"
                className="text-ink-secondary block text-[11.5px] font-medium"
              >
                Ignored extensions
              </label>
              <input
                id="ignoreExtensions"
                type="text"
                disabled={!canManageOrg}
                value={ignoreExtText}
                onChange={(e) => setIgnoreExtText(e.target.value)}
                placeholder=".css, .js, .png"
                className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
              />
            </div>

            <div>
              <label
                htmlFor="dropLevels"
                className="text-ink-secondary block text-[11.5px] font-medium"
              >
                Dropped log levels
              </label>
              <input
                id="dropLevels"
                type="text"
                disabled={!canManageOrg}
                value={dropLevelsText}
                onChange={(e) => setDropLevelsText(e.target.value)}
                placeholder="trace, debug"
                className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
              />
            </div>
          </div>
        </div>
      </div>

      <div className="border-line bg-well/50 flex flex-col gap-2 rounded-md border p-4">
        <label htmlFor="customFieldMappings" className="text-ink text-[13px] font-medium">
          Custom app field mappings (JSON)
        </label>
        <p className="text-ink-muted text-[11.5px]">
          Override Smart Field Mapper alias arrays for <code className="font-mono">custom_app</code>{" "}
          JSON telemetry (e.g.{" "}
          <code className="font-mono">{`{"src_ip": ["clientIp", "x_real_ip"]}`}</code>).
        </p>
        <textarea
          id="customFieldMappings"
          rows={5}
          disabled={!canManageOrg}
          value={mappingsJson}
          onChange={(e) => setMappingsJson(e.target.value)}
          className="border-line bg-canvas text-ink focus:border-line-strong mt-1 w-full rounded border p-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
        />
        {jsonError ? <p className="text-danger text-[11.5px]">{jsonError}</p> : null}
      </div>

      {canManageOrg ? (
        <div className="flex items-center justify-end">
          <button
            type="submit"
            disabled={saving}
            className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-4 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            {saving ? "Saving..." : "Save settings"}
          </button>
        </div>
      ) : null}

      {canManageOrg ? (
        <div className="border-danger/30 bg-danger/5 flex flex-wrap items-center justify-between gap-3 rounded-md border p-4">
          <div>
            <div className="text-ink text-[13px] font-medium">Reset workspace telemetry</div>
            <div className="text-ink-muted text-[11.5px]">
              Clears all logs, incidents, and mitigations for this workspace. Keeps connected hosts,
              API keys, allowlists, and settings.
            </div>
          </div>
          {!confirmReset ? (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="border-danger/40 text-danger hover:bg-danger/10 h-8 shrink-0 cursor-pointer rounded-md border px-3 text-[12px] font-medium transition-colors"
            >
              Reset telemetry
            </button>
          ) : (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={resetting}
                onClick={() => setConfirmReset(false)}
                className="border-line bg-surface text-ink hover:bg-surface-hover h-8 cursor-pointer rounded-md border px-3 text-[12px] font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={resetting}
                onClick={async () => {
                  setResetting(true);
                  try {
                    const ok = await onResetTelemetry();
                    if (ok) setConfirmReset(false);
                  } finally {
                    setResetting(false);
                  }
                }}
                className="bg-danger text-canvas h-8 cursor-pointer rounded-md px-3 text-[12px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
              >
                {resetting ? "Clearing..." : "Confirm reset"}
              </button>
            </div>
          )}
        </div>
      ) : null}
    </form>
  );
});

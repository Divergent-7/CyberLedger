import { CustomFieldMappingsSchema } from "@cyberledger/contracts";
import { zodResolver } from "@hookform/resolvers/zod";
import { memo, useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";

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

const SettingsFormSchema = z.object({
  autoBlockEnabled: z.boolean(),
  autoBlockThreshold: z.coerce
    .number()
    .int()
    .min(1, "Threshold must be between 1 and 100")
    .max(100, "Threshold must be between 1 and 100"),
  defaultDurationMin: z.coerce
    .number()
    .int()
    .min(1, "TTL must be between 1 and 43,200 minutes")
    .max(43_200, "TTL must be between 1 and 43,200 minutes"),
  noiseFilterEnabled: z.boolean(),
  ignorePathsText: z.string(),
  ignoreExtText: z.string(),
  dropLevelsText: z.string(),
  mappingsJson: z.string().superRefine((raw, ctx) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw.trim() || "{}");
    } catch {
      ctx.addIssue({ code: "custom", message: "Invalid JSON in custom field mappings." });
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      ctx.addIssue({
        code: "custom",
        message: "Custom field mappings must be a JSON object.",
      });
      return;
    }
    const validated = CustomFieldMappingsSchema.safeParse(parsed);
    if (!validated.success) {
      ctx.addIssue({
        code: "custom",
        message: validated.error.issues[0]?.message ?? "Invalid custom field mappings schema.",
      });
    }
  }),
});

type SettingsFormInput = z.input<typeof SettingsFormSchema>;
type SettingsFormOutput = z.output<typeof SettingsFormSchema>;

function toFormValues(settings: ApiOrganizationSettings | null): SettingsFormInput {
  return {
    autoBlockEnabled: settings?.autoBlockEnabled ?? true,
    autoBlockThreshold: settings?.autoBlockThreshold ?? 90,
    defaultDurationMin: settings?.defaultBlockDurationMin ?? 60,
    noiseFilterEnabled: settings?.noiseFilterEnabled ?? true,
    ignorePathsText: (settings?.noiseFilterRules.ignorePaths ?? []).join(", "),
    ignoreExtText: (settings?.noiseFilterRules.ignoreExtensions ?? []).join(", "),
    dropLevelsText: (settings?.noiseFilterRules.dropLevels ?? []).join(", "),
    mappingsJson: JSON.stringify(settings?.customFieldMappings ?? {}, null, 2),
  };
}

export const SettingsPanel = memo(function SettingsPanel({
  settings,
  canManageOrg,
  onSaveSettings,
  onResetTelemetry,
}: SettingsPanelProps) {
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);

  const formValues = useMemo(() => toFormValues(settings), [settings]);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<SettingsFormInput, unknown, SettingsFormOutput>({
    resolver: zodResolver(SettingsFormSchema),
    values: formValues,
  });

  const onSubmit = handleSubmit(async (values) => {
    if (!canManageOrg) return;

    const parsedMappings = CustomFieldMappingsSchema.parse(
      JSON.parse(values.mappingsJson.trim() || "{}"),
    );

    const noiseRules: NoiseFilterRules = {};
    const paths = splitList(values.ignorePathsText);
    const extensions = splitList(values.ignoreExtText);
    const levels = splitList(values.dropLevelsText);
    if (paths.length > 0) noiseRules.ignorePaths = paths;
    if (extensions.length > 0) noiseRules.ignoreExtensions = extensions;
    if (levels.length > 0) noiseRules.dropLevels = levels;

    await onSaveSettings({
      auto_block_enabled: values.autoBlockEnabled,
      auto_block_threshold: values.autoBlockThreshold,
      default_block_duration_min: values.defaultDurationMin,
      noise_filter_enabled: values.noiseFilterEnabled,
      noise_filter_rules: noiseRules,
      custom_field_mappings: parsedMappings,
    });
  });

  return (
    <form
      onSubmit={(e) => void onSubmit(e)}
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
              {...register("autoBlockEnabled")}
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
                {...register("autoBlockThreshold")}
                className="border-line bg-canvas text-ink focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
              />
              {errors.autoBlockThreshold ? (
                <p className="text-danger mt-1 text-[11px]">{errors.autoBlockThreshold.message}</p>
              ) : null}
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
                {...register("defaultDurationMin")}
                className="border-line bg-canvas text-ink focus:border-line-strong mt-1 h-8 w-full rounded border px-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
              />
              {errors.defaultDurationMin ? (
                <p className="text-danger mt-1 text-[11px]">{errors.defaultDurationMin.message}</p>
              ) : null}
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
              {...register("noiseFilterEnabled")}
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
              placeholder="/health, /healthz, /metrics"
              {...register("ignorePathsText")}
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
                placeholder=".css, .js, .png"
                {...register("ignoreExtText")}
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
                placeholder="trace, debug"
                {...register("dropLevelsText")}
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
          {...register("mappingsJson")}
          className="border-line bg-canvas text-ink focus:border-line-strong mt-1 w-full rounded border p-2.5 font-mono text-[12px] focus:outline-none disabled:opacity-50"
        />
        {errors.mappingsJson ? (
          <p className="text-danger text-[11.5px]">{errors.mappingsJson.message}</p>
        ) : null}
      </div>

      {canManageOrg ? (
        <div className="flex items-center justify-end">
          <button
            type="submit"
            disabled={isSubmitting}
            className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-4 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            {isSubmitting ? "Saving..." : "Save settings"}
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

import { memo, useEffect, useRef, useState } from "react";

import { API_URL, WWW_URL } from "@/lib/api";
import type { ApiCreatedKey } from "@/lib/types";

interface AddServerModalProps {
  open: boolean;
  canCreateKey: boolean;
  onCreateKey: (name: string) => Promise<ApiCreatedKey | null>;
  onClose: () => void;
  onDone: () => void;
}

type TargetOs = "linux" | "windows";

export const AddServerModal = memo(function AddServerModal({
  open,
  canCreateKey,
  onCreateKey,
  onClose,
  onDone,
}: AddServerModalProps) {
  const copyBtnRef = useRef<HTMLButtonElement>(null);
  const copyTimerRef = useRef<number | null>(null);
  const [targetOs, setTargetOs] = useState<TargetOs>("linux");
  const [copied, setCopied] = useState(false);
  const [keyName, setKeyName] = useState("edge-agent");
  const [creating, setCreating] = useState(false);
  const [createdKey, setCreatedKey] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      copyBtnRef.current?.focus();
    } else {
      setCreatedKey(null);
      setCopied(false);
    }
  }, [open]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  if (!open) return null;

  const isCustomApi = API_URL !== "https://api.cyberledger.dev";
  const linuxApiUrlFlag = isCustomApi ? ` --api-url "${API_URL}"` : "";
  const windowsApiUrlFlag = isCustomApi ? ` -ApiUrl "${API_URL}"` : "";

  const installCommand =
    targetOs === "linux"
      ? createdKey
        ? `curl -sSL "${WWW_URL}/install.sh" | sudo bash -s -- --key "${createdKey}"${linuxApiUrlFlag}`
        : `curl -sSL "${WWW_URL}/install.sh" | sudo bash && sudo cyberledger auth${linuxApiUrlFlag}`
      : createdKey
        ? `& ([scriptblock]::Create((irm "${WWW_URL}/install.ps1"))) -Key "${createdKey}"${windowsApiUrlFlag}`
        : `irm "${WWW_URL}/install.ps1" | iex; cyberledger auth${linuxApiUrlFlag}`;

  const handleCopy = async () => {
    await navigator.clipboard?.writeText(installCommand).catch(() => null);
    setCopied(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => setCopied(false), 1800);
  };

  const handleMintKey = async () => {
    const trimmed = keyName.trim();
    if (!trimmed || creating) return;
    setCreating(true);
    try {
      const result = await onCreateKey(trimmed);
      if (result) {
        setCreatedKey(result.apiKey);
      }
    } finally {
      setCreating(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="modalTitle"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-[2px]"
    >
      <div className="border-line-strong bg-panel w-full max-w-[580px] rounded-lg border p-6 shadow-2xl">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="modalTitle" className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
            Connect a host
          </h2>
          <div
            role="tablist"
            aria-label="Target operating system"
            className="border-line bg-well inline-flex rounded-md border p-0.5"
          >
            {(
              [
                { id: "linux", label: "Linux" },
                { id: "windows", label: "Windows" },
              ] as const
            ).map((option) => (
              <button
                key={option.id}
                type="button"
                role="tab"
                aria-selected={targetOs === option.id}
                onClick={() => {
                  setTargetOs(option.id);
                  setCopied(false);
                }}
                className={`cursor-pointer rounded px-2.5 py-1 text-[11.5px] font-medium transition-colors ${
                  targetOs === option.id
                    ? "bg-surface text-ink shadow-xs"
                    : "text-ink-muted hover:text-ink"
                }`}
              >
                {option.label}
              </button>
            ))}
          </div>
        </div>
        <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
          {targetOs === "linux" ? (
            <>
              Run the installer on Ubuntu or Debian to set up the{" "}
              <code className="font-mono text-[12px]">cyberledger</code> CLI, systemd SOAR agent,
              and Fluent Bit templates, then approve the host in your browser.
            </>
          ) : (
            <>
              Run in an <strong>Administrator PowerShell</strong> window on Windows 10/11 or Server
              2019+ to install the <code className="font-mono text-[12px]">cyberledger</code> CLI,
              Windows Defender Firewall SOAR agent, and Fluent Bit Event Log collectors.
            </>
          )}
        </p>

        <div className="border-line bg-well mt-4 flex items-center justify-between gap-3 rounded-md border px-3 py-2.5">
          <code className="text-ink-soft overflow-x-auto font-mono text-[11.5px] whitespace-nowrap">
            <span className="text-accent mr-1.5 select-none">
              {targetOs === "linux" ? "$" : "PS>"}
            </span>
            {installCommand}
          </code>
          <button
            ref={copyBtnRef}
            type="button"
            onClick={() => void handleCopy()}
            className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover shrink-0 cursor-pointer rounded border px-2.5 py-1 text-[12px] font-medium transition-colors"
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>

        {canCreateKey ? (
          <div className="border-line bg-well/60 mt-4 rounded-md border p-3">
            <label
              htmlFor="modalKeyName"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              Headless / CI mode: generate a dedicated host API key (shown once)
            </label>
            <div className="mt-2 flex items-center gap-2">
              <input
                id="modalKeyName"
                type="text"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                placeholder="prod-edge-01"
                className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong h-8 flex-1 rounded border px-2.5 font-mono text-[12px] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => void handleMintKey()}
                disabled={creating || !keyName.trim()}
                className="bg-ink text-canvas h-8 shrink-0 cursor-pointer rounded px-3 text-[12px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
              >
                {creating ? "Generating..." : "Generate key"}
              </button>
            </div>
            {createdKey ? (
              <p className="text-safe mt-2 font-mono text-[11px]">
                Key created and inserted into the command above — copy it now; it will not be shown
                again.
              </p>
            ) : null}
          </div>
        ) : null}

        <p className="text-ink-muted mt-2.5 text-[11.5px]">
          After install, run <code className="font-mono">cyberledger status</code> or{" "}
          <code className="font-mono">cyberledger test</code> on the host to verify connectivity.
        </p>

        <div className="mt-5 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover h-8 cursor-pointer rounded-md border px-3 text-[12.5px] font-medium transition-colors"
          >
            Close
          </button>
          <button
            type="button"
            onClick={onDone}
            className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90"
          >
            Refresh fleet
          </button>
        </div>
      </div>
    </div>
  );
});

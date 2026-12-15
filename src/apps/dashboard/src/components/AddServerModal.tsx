import * as Dialog from "@radix-ui/react-dialog";
import { Check, Copy } from "lucide-react";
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
  const copyTimerRef = useRef<number | null>(null);
  const [targetOs, setTargetOs] = useState<TargetOs>("linux");
  const [copied, setCopied] = useState(false);
  const [keyName, setKeyName] = useState("edge-agent");
  const [creating, setCreating] = useState(false);
  const [createdKey, setCreatedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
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

  const isCustomApi = API_URL !== "https://api.cyberledger.dev";
  const linuxApiUrlFlag = isCustomApi ? ` --api-url "${API_URL}"` : "";
  const windowsApiUrlFlag = isCustomApi ? ` -ApiUrl '${API_URL}'` : "";

  const installCommand =
    targetOs === "linux"
      ? createdKey
        ? `curl -sSL "${WWW_URL}/install.sh" | sudo bash && printf '%s\\n' "${createdKey}" | sudo cyberledger auth --key-stdin${linuxApiUrlFlag}`
        : `curl -sSL "${WWW_URL}/install.sh" | sudo bash && sudo cyberledger auth${linuxApiUrlFlag}`
      : createdKey
        ? `powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm '${WWW_URL}/install.ps1'))) -Key '${createdKey}'${windowsApiUrlFlag}"`
        : `powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm '${WWW_URL}/install.ps1'))) -Pair${windowsApiUrlFlag}"`;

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
    <Dialog.Root
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/65 backdrop-blur-[2px]" />
        <Dialog.Content className="border-line-strong bg-panel fixed top-1/2 left-1/2 z-50 w-[calc(100%-2rem)] max-w-[580px] -translate-x-1/2 -translate-y-1/2 rounded-lg border p-6 shadow-2xl focus:outline-none">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Dialog.Title className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
              Connect a host
            </Dialog.Title>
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

          <Dialog.Description className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
            {targetOs === "linux" ? (
              <>
                Run the installer on Ubuntu or Debian to set up the{" "}
                <code className="font-mono text-[12px]">cyberledger</code> CLI, systemd SOAR agent,
                and Fluent Bit templates, then approve the host in your browser.
              </>
            ) : (
              <>
                Run in <strong>Command Prompt (cmd)</strong> or <strong>PowerShell</strong> on
                Windows 10/11 or Server 2019+ (auto-prompts for Administrator access) to install the{" "}
                <code className="font-mono text-[12px]">cyberledger</code> CLI, Windows Defender
                Firewall SOAR agent, and Fluent Bit Event Log collectors.
              </>
            )}
          </Dialog.Description>

          <div className="border-line bg-well mt-4 flex items-center justify-between gap-3 rounded-md border px-3 py-2.5">
            <code className="text-ink-soft overflow-x-auto font-mono text-[11.5px] whitespace-nowrap">
              <span className="text-accent mr-1.5 select-none">
                {targetOs === "linux" ? "$" : ">"}
              </span>
              {installCommand}
            </code>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded border px-2.5 py-1 text-[12px] font-medium transition-colors"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{copied ? "Copied" : "Copy"}</span>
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
                  Key created and inserted into the command above — copy it now; it will not be
                  shown again.
                </p>
              ) : null}
            </div>
          ) : null}

          <p className="text-ink-muted mt-2.5 text-[11.5px]">
            After install, run <code className="font-mono">cyberledger status</code> or{" "}
            <code className="font-mono">cyberledger test</code> on the host to verify connectivity.
          </p>

          <div className="mt-5 flex items-center justify-end gap-2">
            <Dialog.Close asChild>
              <button
                type="button"
                className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover h-8 cursor-pointer rounded-md border px-3 text-[12.5px] font-medium transition-colors"
              >
                Close
              </button>
            </Dialog.Close>
            <button
              type="button"
              onClick={onDone}
              className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90"
            >
              Refresh fleet
            </button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
});

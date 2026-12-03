import { memo, useEffect, useRef, useState } from "react";

import { API_URL } from "@/lib/api";
import type { ApiCreatedKey } from "@/lib/types";

interface AddServerModalProps {
  open: boolean;
  canCreateKey: boolean;
  onCreateKey: (name: string) => Promise<ApiCreatedKey | null>;
  onClose: () => void;
  onDone: () => void;
}

export const AddServerModal = memo(function AddServerModal({
  open,
  canCreateKey,
  onCreateKey,
  onClose,
  onDone,
}: AddServerModalProps) {
  const copyBtnRef = useRef<HTMLButtonElement>(null);
  const copyTimerRef = useRef<number | null>(null);
  const [copied, setCopied] = useState(false);
  const [keyName, setKeyName] = useState("linux-edge-agent");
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

  const displayKey = createdKey ?? "<YOUR_CL_LIVE_API_KEY>";
  const sampleCommand = `curl -sS -X POST "${API_URL}/api/v1/ingest" -H "x-api-key: ${displayKey}" -H "Content-Type: application/json" -d '{"hostname":"$(hostname)","source_layer":"linux_auth","events":["Failed password for root from 203.0.113.45 port 54321 ssh2"]}'`;

  const handleCopy = async () => {
    await navigator.clipboard?.writeText(sampleCommand).catch(() => null);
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
        <h2 id="modalTitle" className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
          Connect a Linux server
        </h2>
        <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
          Point Fluent Bit at <code className="font-mono text-[12px]">{API_URL}/api/v1/ingest</code>{" "}
          and connect the outbound SOAR agent to{" "}
          <code className="font-mono text-[12px]">/agent</code> using an organization API key.
        </p>

        {canCreateKey ? (
          <div className="border-line bg-well/60 mt-4 rounded-md border p-3">
            <label
              htmlFor="modalKeyName"
              className="text-ink-secondary block text-[11.5px] font-medium"
            >
              Generate a dedicated host API key (shown once)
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
                Key created and inserted below — copy it now; it will not be shown again.
              </p>
            ) : null}
          </div>
        ) : null}

        <div className="border-line bg-well mt-4 flex items-center justify-between gap-3 rounded-md border px-3 py-2.5">
          <code className="text-ink-soft overflow-x-auto font-mono text-[11.5px] whitespace-nowrap">
            <span className="text-accent mr-1.5 select-none">$</span>
            {sampleCommand}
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

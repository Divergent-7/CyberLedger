import { CyberLedgerMark } from "@cyberledger/ui";
import { useCallback, useEffect, useState } from "react";

import { ApiRequestError, type CyberLedgerApiClient } from "@/lib/api";
import type { ApiDevicePairingLookup } from "@/lib/types";

export interface DevicePairingViewProps {
  initialCode: string | null;
  activeOrgName: string;
  canApprove: boolean;
  apiClient: CyberLedgerApiClient;
  onComplete: () => void;
}

interface PairingErrorState {
  status?: number;
  message: string;
}

function formatPairingError(err: unknown, fallback: string): PairingErrorState {
  if (err instanceof ApiRequestError) {
    if (err.status === 404) {
      return {
        status: 404,
        message:
          err.message ||
          "Pairing code not found or expired. Run `sudo cyberledger auth` again on your server.",
      };
    }
    if (err.status === 409) {
      return {
        status: 409,
        message: err.message || "This pairing code has already been used or expired.",
      };
    }
    return { status: err.status, message: err.message || fallback };
  }
  if (err instanceof Error && err.message) {
    return { message: err.message };
  }
  return { message: fallback };
}

function formatExpiry(iso: string): string | null {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return null;
  return new Date(ms).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function DevicePairingView({
  initialCode,
  activeOrgName,
  canApprove,
  apiClient,
  onComplete,
}: DevicePairingViewProps) {
  const normalizedInitial = initialCode?.trim().toUpperCase() ?? "";
  const [inputCode, setInputCode] = useState(normalizedInitial);
  const [lookup, setLookup] = useState<ApiDevicePairingLookup | null>(null);
  const [loading, setLoading] = useState(Boolean(normalizedInitial));
  const [submitting, setSubmitting] = useState<"approve" | "deny" | null>(null);
  const [error, setError] = useState<PairingErrorState | null>(null);

  const performLookup = useCallback(
    async (rawCode: string, signal?: AbortSignal) => {
      const code = rawCode.trim().toUpperCase();
      if (!code) return;
      setLoading(true);
      setError(null);
      try {
        const result = await apiClient.getDevicePairing(code, signal);
        if (signal?.aborted) return;
        setLookup(result);
      } catch (err) {
        if (signal?.aborted) return;
        setLookup(null);
        setError(formatPairingError(err, "Unable to look up pairing code"));
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [apiClient],
  );

  useEffect(() => {
    if (!normalizedInitial) return;
    const controller = new AbortController();
    void performLookup(normalizedInitial, controller.signal);
    return () => controller.abort();
  }, [normalizedInitial, performLookup]);

  const handleManualLookup = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputCode.trim() || loading) return;
    void performLookup(inputCode);
  };

  const handleDecision = async (action: "approve" | "deny") => {
    if (!lookup || !canApprove || submitting) return;
    setSubmitting(action);
    setError(null);
    try {
      const result =
        action === "approve"
          ? await apiClient.approveDevicePairing(lookup.userCode)
          : await apiClient.denyDevicePairing(lookup.userCode);
      setLookup({
        ...lookup,
        status: result.status,
        hostname: result.hostname,
        userCode: result.userCode,
      });
    } catch (err) {
      setError(
        formatPairingError(
          err,
          action === "approve" ? "Failed to approve host pairing" : "Failed to deny host pairing",
        ),
      );
    } finally {
      setSubmitting(null);
    }
  };

  const handleReset = () => {
    setLookup(null);
    setError(null);
    setInputCode("");
  };

  const expiryLabel = lookup ? formatExpiry(lookup.expiresAt) : null;

  return (
    <div className="bg-canvas text-ink flex min-h-svh flex-col items-center justify-center px-4 py-8">
      <div className="border-line-strong bg-panel w-full max-w-[460px] rounded-lg border p-6 shadow-2xl">
        <div className="mb-5 flex items-center justify-between gap-2">
          <CyberLedgerMark size={20} />
          <span className="border-line bg-well text-ink-muted rounded border px-2 py-0.5 font-mono text-[10.5px] uppercase">
            Host pairing
          </span>
        </div>

        {loading ? (
          <div className="py-6 text-center">
            <p className="text-ink text-[15px] font-semibold tracking-[-0.02em]">
              Looking up pairing code...
            </p>
            <p className="text-ink-muted mt-1.5 font-mono text-[12px]">{inputCode}</p>
          </div>
        ) : error ? (
          <div>
            <h1 className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
              {error.status === 404
                ? "Pairing code not found"
                : error.status === 409
                  ? "Pairing code unavailable"
                  : "Pairing request failed"}
            </h1>
            <div className="border-danger/40 bg-danger/10 text-danger mt-3 rounded-md border px-3.5 py-2.5 text-[12.5px] leading-[1.5]">
              {error.message}
            </div>
            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={handleReset}
                className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover h-8 cursor-pointer rounded-md border px-3 text-[12.5px] font-medium transition-colors"
              >
                Try another code
              </button>
              <button
                type="button"
                onClick={onComplete}
                className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90"
              >
                Return to console
              </button>
            </div>
          </div>
        ) : lookup?.status === "approved" ? (
          <div>
            <div className="bg-safe/15 text-safe mb-3 inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-mono text-[11px] font-medium">
              <span className="bg-safe h-1.5 w-1.5 rounded-full" aria-hidden="true" />
              Approved
            </div>
            <h1 className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
              Host paired — return to your terminal
            </h1>
            <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
              <code className="text-ink font-mono text-[12.5px]">{lookup.hostname}</code> is now
              authorized to connect to <span className="text-ink font-medium">{activeOrgName}</span>
              . The CLI will finish provisioning automatically.
            </p>
            <div className="mt-5 flex items-center justify-end">
              <button
                type="button"
                onClick={onComplete}
                className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90"
              >
                Return to console
              </button>
            </div>
          </div>
        ) : lookup?.status === "denied" ? (
          <div>
            <div className="bg-danger/15 text-danger mb-3 inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-mono text-[11px] font-medium">
              <span className="bg-danger h-1.5 w-1.5 rounded-full" aria-hidden="true" />
              Denied
            </div>
            <h1 className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
              Pairing request denied
            </h1>
            <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
              The request from{" "}
              <code className="text-ink font-mono text-[12.5px]">{lookup.hostname}</code> (
              <code className="font-mono text-[12px]">{lookup.userCode}</code>) was rejected and no
              API key was issued.
            </p>
            <div className="mt-5 flex items-center justify-end">
              <button
                type="button"
                onClick={onComplete}
                className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90"
              >
                Return to console
              </button>
            </div>
          </div>
        ) : lookup?.status === "pending" ? (
          <div>
            <h1 className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
              Verify host pairing code
            </h1>
            <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
              Confirm that the code below matches the one shown in your server terminal before
              approving access.
            </p>

            <div className="border-line bg-well mt-4 rounded-md border px-4 py-3 text-center">
              <div className="text-ink-muted font-mono text-[10.5px] tracking-[0.08em] uppercase">
                Pairing code
              </div>
              <div className="text-ink mt-1 font-mono text-[24px] font-semibold tracking-[0.14em]">
                {lookup.userCode}
              </div>
            </div>

            <dl className="border-line bg-well/60 mt-4 divide-y divide-white/5 rounded-md border text-[12.5px]">
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Hostname</dt>
                <dd className="text-ink truncate font-mono">{lookup.hostname}</dd>
              </div>
              {lookup.osInfo ? (
                <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                  <dt className="text-ink-muted">OS</dt>
                  <dd className="text-ink-secondary truncate font-mono text-[12px]">
                    {lookup.osInfo}
                  </dd>
                </div>
              ) : null}
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <dt className="text-ink-muted">Target workspace</dt>
                <dd className="text-ink truncate font-medium">{activeOrgName}</dd>
              </div>
              {expiryLabel ? (
                <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                  <dt className="text-ink-muted">Expires</dt>
                  <dd className="text-ink-secondary font-mono text-[12px]">{expiryLabel}</dd>
                </div>
              ) : null}
            </dl>

            {!canApprove ? (
              <div className="border-warn/40 bg-warn/10 text-warn mt-4 rounded-md border px-3 py-2 text-[12px] leading-[1.5]">
                Only organization owners and admins can approve or deny host pairing requests.
              </div>
            ) : null}

            <div className="mt-5 flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={onComplete}
                className="text-ink-muted hover:text-ink cursor-pointer text-[12px] font-medium transition-colors"
              >
                Return to console
              </button>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!canApprove || submitting !== null}
                  onClick={() => void handleDecision("deny")}
                  className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover h-8 cursor-pointer rounded-md border px-3 text-[12.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {submitting === "deny" ? "Denying..." : "Deny"}
                </button>
                <button
                  type="button"
                  disabled={!canApprove || submitting !== null}
                  onClick={() => void handleDecision("approve")}
                  className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {submitting === "approve" ? "Approving..." : "Approve & connect host"}
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div>
            <h1 className="text-ink text-[16px] font-semibold tracking-[-0.02em]">
              Pair a Linux server
            </h1>
            <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
              Enter the pairing code displayed by{" "}
              <code className="font-mono text-[12px]">sudo cyberledger auth</code> on your host to
              connect it to <span className="text-ink font-medium">{activeOrgName}</span>.
            </p>

            <form onSubmit={handleManualLookup} className="mt-4 flex flex-col gap-3">
              <div>
                <label
                  htmlFor="pairingCodeInput"
                  className="text-ink-secondary block text-[12px] font-medium"
                >
                  Pairing code
                </label>
                <input
                  id="pairingCodeInput"
                  type="text"
                  value={inputCode}
                  onChange={(e) => setInputCode(e.target.value.toUpperCase())}
                  placeholder="ABCD-EFGH"
                  autoComplete="off"
                  spellCheck={false}
                  required
                  className="border-line bg-canvas text-ink placeholder:text-ink-muted focus:border-line-strong mt-1 h-10 w-full rounded-md border px-3 font-mono text-[15px] tracking-[0.12em] uppercase focus:outline-none"
                />
              </div>
              <div className="flex items-center justify-between gap-2 pt-1">
                <button
                  type="button"
                  onClick={onComplete}
                  className="border-line bg-surface text-ink-secondary hover:text-ink h-8 cursor-pointer rounded-md border px-3 text-[12px] font-medium transition-colors"
                >
                  Return to console
                </button>
                <button
                  type="submit"
                  disabled={!inputCode.trim() || loading}
                  className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-4 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:opacity-50"
                >
                  Look up code
                </button>
              </div>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}

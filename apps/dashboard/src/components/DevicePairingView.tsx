import { CyberLedgerMark } from "@cyberledger/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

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
  const queryClient = useQueryClient();
  const normalizedInitial = initialCode?.trim().toUpperCase() ?? "";
  const [inputCode, setInputCode] = useState(normalizedInitial);
  const [activeCode, setActiveCode] = useState<string>(normalizedInitial);

  const lookupQuery = useQuery({
    queryKey: ["device-pairing", activeCode],
    queryFn: ({ signal }) => apiClient.getDevicePairing(activeCode, signal),
    enabled: Boolean(activeCode),
    retry: false,
  });

  const decisionMutation = useMutation({
    mutationFn: async (action: "approve" | "deny") => {
      const targetCode = lookupQuery.data?.userCode ?? activeCode;
      return action === "approve"
        ? apiClient.approveDevicePairing(targetCode)
        : apiClient.denyDevicePairing(targetCode);
    },
    onSuccess: (result) => {
      queryClient.setQueryData<ApiDevicePairingLookup | undefined>(
        ["device-pairing", activeCode],
        (prev) =>
          prev
            ? {
                ...prev,
                status: result.status,
                hostname: result.hostname,
                userCode: result.userCode,
              }
            : prev,
      );
    },
  });

  const handleManualLookup = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = inputCode.trim().toUpperCase();
    if (!trimmed) return;
    decisionMutation.reset();
    if (trimmed === activeCode) {
      void lookupQuery.refetch();
    } else {
      setActiveCode(trimmed);
    }
  };

  const handleReset = () => {
    decisionMutation.reset();
    setActiveCode("");
    setInputCode("");
  };

  const lookup = activeCode ? (lookupQuery.data ?? null) : null;
  // A CLI sign-in mints a personal token for the approving user, so any member may decide it.
  const isCliLogin = lookup?.client === "cli";
  const mayDecide = canApprove || isCliLogin;
  const rawError = decisionMutation.error ?? lookupQuery.error;
  const error = rawError
    ? formatPairingError(
        rawError,
        decisionMutation.error
          ? "Failed to process host pairing decision"
          : "Unable to look up pairing code",
      )
    : null;
  const loading = Boolean(activeCode) && lookupQuery.isLoading;
  const submittingAction = decisionMutation.isPending ? decisionMutation.variables : null;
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
              {isCliLogin ? "CLI signed in" : "Host paired"} — return to your terminal
            </h1>
            {isCliLogin ? (
              <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
                <code className="font-mono text-[12px]">cyberledger-cli</code> on{" "}
                <code className="text-ink font-mono text-[12.5px]">{lookup.hostname}</code> received
                a personal write token for your account in{" "}
                <span className="text-ink font-medium">{activeOrgName}</span>. Revoke it any time
                under API Keys → Personal access tokens.
              </p>
            ) : (
              <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
                <code className="text-ink font-mono text-[12.5px]">{lookup.hostname}</code> is now
                authorized to connect to{" "}
                <span className="text-ink font-medium">{activeOrgName}</span>. The CLI will finish
                provisioning automatically.
              </p>
            )}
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
              credential was issued.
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
              {isCliLogin ? "Approve CLI sign-in" : "Verify host pairing code"}
            </h1>
            <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
              {isCliLogin
                ? "Confirm that the code below matches the one shown by cyberledger-cli login. Approving issues a personal write token that acts as you."
                : "Confirm that the code below matches the one shown in your server terminal before approving access."}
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

            {!mayDecide ? (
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
                  disabled={!mayDecide || decisionMutation.isPending}
                  onClick={() => decisionMutation.mutate("deny")}
                  className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover h-8 cursor-pointer rounded-md border px-3 text-[12.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {submittingAction === "deny" ? "Denying..." : "Deny"}
                </button>
                <button
                  type="button"
                  disabled={!mayDecide || decisionMutation.isPending}
                  onClick={() => decisionMutation.mutate("approve")}
                  className="bg-ink text-canvas h-8 cursor-pointer rounded-md px-3.5 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {submittingAction === "approve"
                    ? "Approving..."
                    : isCliLogin
                      ? "Approve sign-in"
                      : "Approve & connect host"}
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div>
            <h1 className="text-ink text-[16px] font-semibold tracking-[-0.02em]">Pair a host</h1>
            <p className="text-ink-secondary mt-1.5 text-[13px] leading-[1.55]">
              Enter the pairing code displayed by{" "}
              <code className="font-mono text-[12px]">cyberledger auth</code> on your Linux or
              Windows host to connect it to{" "}
              <span className="text-ink font-medium">{activeOrgName}</span>.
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

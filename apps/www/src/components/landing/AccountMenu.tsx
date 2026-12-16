"use client";

import * as Popover from "@radix-ui/react-popover";
import { ChevronDown, LogOut, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { useLandingAuth } from "@/components/landing/LandingAuthContext";
import { authClient } from "@/lib/auth/client";
import { type AuthUser, getUserDisplayName, getUserInitials } from "@/lib/auth/types";
import { API_URL } from "@/lib/config";

const MEMBER_SINCE_FORMATTER = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  year: "numeric",
});

function formatMemberSince(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return MEMBER_SINCE_FORMATTER.format(date);
}

export function AccountMenu({ user }: { user: AuthUser }) {
  const router = useRouter();
  const { setUser } = useLandingAuth();

  const [open, setOpen] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [busyAction, setBusyAction] = useState<"signout" | "delete" | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const displayName = getUserDisplayName(user);
  const initials = getUserInitials(user.name, user.email);
  const memberSince = formatMemberSince(user.createdAt);
  const isBusy = busyAction !== null;

  const handleOpenChange = (nextOpen: boolean) => {
    if (isBusy) return;
    setOpen(nextOpen);
    if (!nextOpen) {
      setConfirmingDelete(false);
      setErrorMessage(null);
    }
  };

  const handleSignOut = async () => {
    if (isBusy) return;
    setBusyAction("signout");
    setErrorMessage(null);

    try {
      const { error } = await authClient.signOut();
      if (error) {
        setErrorMessage(error.message || "Unable to sign out right now.");
        return;
      }

      setOpen(false);
      setConfirmingDelete(false);
      setUser(null);
      router.refresh();
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Unable to sign out right now.");
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteAccount = async () => {
    if (isBusy) return;
    setBusyAction("delete");
    setErrorMessage(null);

    try {
      const res = await fetch(`${API_URL}/api/account`, {
        method: "DELETE",
        credentials: "include",
      });

      if (!res.ok) {
        const data = (await res.json().catch(() => null)) as { error?: string } | null;
        setErrorMessage(data?.error || "Unable to delete your account right now.");
        return;
      }

      await authClient.signOut().catch(() => {});
      setOpen(false);
      setConfirmingDelete(false);
      setUser(null);
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Unable to delete your account right now.",
      );
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <Popover.Root open={open} onOpenChange={handleOpenChange}>
      <Popover.Trigger asChild>
        <button
          type="button"
          aria-label={`Account menu for ${displayName}`}
          className={`border-line inline-flex h-8 cursor-pointer items-center gap-2 rounded-md border pr-2.5 pl-1.5 text-[13px] font-medium transition-colors ${
            open
              ? "border-line-hover bg-surface text-ink"
              : "bg-panel text-ink hover:border-line-hover hover:bg-surface"
          }`}
        >
          <span
            aria-hidden="true"
            className="border-line bg-surface text-ink-soft flex h-5 w-5 shrink-0 items-center justify-center rounded border font-mono text-[10px] font-medium"
          >
            {initials}
          </span>
          <span className="hidden max-w-[140px] truncate sm:inline">{displayName}</span>
          <ChevronDown
            aria-hidden="true"
            className={`text-ink-muted h-3.5 w-3.5 shrink-0 transition-transform duration-150 ${
              open ? "rotate-180" : ""
            }`}
          />
        </button>
      </Popover.Trigger>

      <Popover.Portal>
        <Popover.Content
          id="account-menu-panel"
          align="end"
          sideOffset={8}
          aria-label="Account details"
          onInteractOutside={(e) => {
            if (isBusy) e.preventDefault();
          }}
          onEscapeKeyDown={(e) => {
            if (isBusy) e.preventDefault();
          }}
          className="border-line bg-panel z-50 w-[296px] overflow-hidden rounded-lg border shadow-[0_18px_48px_rgba(0,0,0,0.55)] focus:outline-none sm:w-[316px]"
        >
          <div className="p-4">
            <div className="flex items-center gap-3">
              <div
                aria-hidden="true"
                className="border-line bg-surface text-ink-soft flex h-10 w-10 shrink-0 items-center justify-center rounded-md border font-mono text-[12.5px] font-medium"
              >
                {initials}
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-ink truncate text-[14px] font-semibold tracking-[-0.01em]">
                  {displayName}
                </div>
                <div className="text-ink-secondary truncate font-mono text-[11.5px]">
                  {user.email}
                </div>
              </div>
            </div>

            <div className="border-line bg-well mt-3.5 flex flex-col gap-1.5 rounded-md border px-3 py-2.5 font-mono text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-ink-muted">Status</span>
                <span className="text-safe inline-flex items-center gap-1.5">
                  <span className="bg-safe h-1.5 w-1.5 rounded-full" aria-hidden="true" />
                  Signed in
                </span>
              </div>
              {memberSince ? (
                <div className="border-line flex items-center justify-between gap-2 border-t pt-1.5">
                  <span className="text-ink-muted">Member since</span>
                  <span className="text-ink-soft">{memberSince}</span>
                </div>
              ) : null}
              <div className="border-line flex items-center justify-between gap-2 border-t pt-1.5">
                <span className="text-ink-muted">Email</span>
                <span className={user.emailVerified ? "text-safe" : "text-ink-secondary"}>
                  {user.emailVerified ? "Verified" : "Unverified"}
                </span>
              </div>
            </div>
          </div>

          {errorMessage ? (
            <div
              role="alert"
              className="border-danger/35 bg-danger/10 text-danger mx-4 mb-3 rounded-md border px-3 py-2 text-[12px] leading-[1.45]"
            >
              {errorMessage}
            </div>
          ) : null}

          {!confirmingDelete ? (
            <div className="border-line flex flex-col gap-1 border-t p-2">
              <button
                type="button"
                onClick={() => void handleSignOut()}
                disabled={isBusy}
                className="text-ink-soft hover:bg-surface hover:text-ink flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60"
              >
                <LogOut className="text-ink-muted h-[15px] w-[15px] shrink-0" aria-hidden="true" />
                <span>{busyAction === "signout" ? "Signing out..." : "Sign out"}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setErrorMessage(null);
                  setConfirmingDelete(true);
                }}
                disabled={isBusy}
                className="text-danger hover:bg-danger/10 flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 text-left text-[13px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60"
              >
                <Trash2 className="h-[15px] w-[15px] shrink-0" aria-hidden="true" />
                <span>Delete account</span>
              </button>
            </div>
          ) : (
            <div className="border-line bg-well/60 border-t p-3.5">
              <div className="text-ink text-[13px] font-semibold">Delete your account?</div>
              <p className="text-ink-secondary mt-1 text-[12px] leading-[1.5]">
                This permanently deletes{" "}
                <span className="text-ink-soft font-mono">{user.email}</span> and signs you out of
                all sessions. This action cannot be undone.
              </p>
              <div className="mt-3 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setConfirmingDelete(false);
                    setErrorMessage(null);
                  }}
                  disabled={isBusy}
                  className="border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink inline-flex h-8 cursor-pointer items-center rounded-md border px-3 text-[12.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteAccount()}
                  disabled={isBusy}
                  className="bg-danger text-canvas inline-flex h-8 cursor-pointer items-center rounded-md px-3 text-[12.5px] font-medium transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {busyAction === "delete" ? "Deleting..." : "Delete account"}
                </button>
              </div>
            </div>
          )}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

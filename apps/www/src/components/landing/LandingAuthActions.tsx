"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";

import { useLandingAuth } from "@/components/landing/LandingAuthContext";
import { DASHBOARD_URL } from "@/lib/config";

export function HeroAuthActions() {
  const { user } = useLandingAuth();

  return (
    <div className="mt-9 flex flex-wrap items-center justify-center gap-3">
      {user ? (
        <>
          <a
            href={DASHBOARD_URL}
            className="bg-ink text-canvas inline-flex h-11 items-center gap-2 rounded-md px-6 text-[14px] font-medium transition-opacity hover:opacity-90"
          >
            <span>Open live dashboard</span>
            <span aria-hidden="true">&rarr;</span>
          </a>
          <a
            href="#start"
            className="border-line bg-panel/90 text-ink hover:border-line-hover hover:bg-surface inline-flex h-11 items-center rounded-md border px-6 text-[14px] font-medium transition-colors"
          >
            Deploy an agent
          </a>
        </>
      ) : (
        <>
          <Link
            href="/signup"
            className="bg-ink text-canvas inline-flex h-11 items-center gap-2 rounded-md px-6 text-[14px] font-medium transition-opacity hover:opacity-90"
          >
            <span>Start protecting</span>
            <span aria-hidden="true">&rarr;</span>
          </Link>
          <a
            href={DASHBOARD_URL}
            className="border-line bg-panel/90 text-ink hover:border-line-hover hover:bg-surface inline-flex h-11 items-center rounded-md border px-6 text-[14px] font-medium transition-colors"
          >
            Open live dashboard
          </a>
        </>
      )}
    </div>
  );
}

export function DeployAuthActions() {
  const { user } = useLandingAuth();

  return (
    <div className="mt-7 flex flex-wrap items-center gap-3">
      {user ? (
        <a
          href={DASHBOARD_URL}
          className="bg-ink text-canvas inline-flex h-11 items-center gap-2 rounded-md px-5 text-[14px] font-medium transition-opacity hover:opacity-90"
        >
          <span>Open live dashboard</span>
          <span aria-hidden="true">&rarr;</span>
        </a>
      ) : (
        <>
          <Link
            href="/signup"
            className="bg-ink text-canvas inline-flex h-11 items-center rounded-md px-5 text-[14px] font-medium transition-opacity hover:opacity-90"
          >
            Get started free
          </Link>
          <a
            href={DASHBOARD_URL}
            className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover inline-flex h-11 items-center rounded-md border px-5 text-[14px] font-medium transition-colors"
          >
            Open live dashboard
          </a>
        </>
      )}
    </div>
  );
}

export function FooterSignInLink() {
  const { user } = useLandingAuth();

  return user ? null : (
    <Link href="/login" className="hover:text-ink transition-colors">
      Sign in
    </Link>
  );
}

export function CopyInstallButton({ command }: { command: string }) {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const resetTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (resetTimerRef.current !== null) {
        window.clearTimeout(resetTimerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    let copied = false;
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(command);
        copied = true;
      } catch {
        copied = false;
      }
    }

    if (!copied) {
      const ta = document.createElement("textarea");
      ta.value = command;
      ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;opacity:0";
      document.body.appendChild(ta);
      ta.select();
      try {
        copied = document.execCommand("copy");
      } catch {
        copied = false;
      }
      document.body.removeChild(ta);
    }

    setCopyState(copied ? "copied" : "failed");
    if (resetTimerRef.current !== null) {
      window.clearTimeout(resetTimerRef.current);
    }
    resetTimerRef.current = window.setTimeout(() => setCopyState("idle"), 1800);
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label="Copy install command"
      className={`shrink-0 cursor-pointer rounded border px-2.5 py-1 text-[11.5px] font-medium transition-colors ${
        copyState === "copied"
          ? "border-safe/30 bg-safe/12 text-safe"
          : "border-line bg-surface text-ink-soft hover:border-line-hover hover:text-ink"
      }`}
    >
      {copyState === "copied" ? "Copied" : copyState === "failed" ? "Copy failed" : "Copy"}
    </button>
  );
}

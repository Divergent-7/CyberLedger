"use client";

import { LoginFormSchema, SignupFormSchema } from "@cyberledger/contracts";
import { zodResolver } from "@hookform/resolvers/zod";
import { Eye, EyeOff, Info } from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { useForm } from "react-hook-form";

import { CyberLedgerLogo } from "@/components/brand/CyberLedgerLogo";
import { authClient } from "@/lib/auth/client";
import { DASHBOARD_URL } from "@/lib/config";

export type AuthMode = "login" | "signup";

interface NoticeState {
  tone: "info" | "error" | "success";
  message: string;
  link?: { href: string; label: string };
}

interface AuthFormValues {
  fullName: string;
  email: string;
  password: string;
  remember: boolean;
}

const UPPER_RE = /[A-Z]/;
const LOWER_RE = /[a-z]/;
const DIGIT_RE = /\d/;
const SPECIAL_RE = /[^A-Za-z0-9]/;

const STRENGTH_LABELS = ["Min. 8 chars", "Weak", "Fair", "Good", "Strong"] as const;
const STRENGTH_BAR_INDICES = [0, 1, 2, 3] as const;
const STRENGTH_LABEL_CLASS = [
  "text-ink-muted",
  "text-danger",
  "text-warn",
  "text-safe",
  "text-safe",
] as const;

const NOTICE_TONE_CLASS: Record<NoticeState["tone"], string> = {
  error: "border-danger/35 bg-danger/10 text-danger",
  success: "border-safe/35 bg-safe/10 text-safe",
  info: "border-line bg-well text-ink-soft",
};

const GOOGLE_ICON = (
  <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
    <path
      fill="#EA4335"
      d="M12 10.2v3.9h5.5c-.2 1.3-1.5 3.8-5.5 3.8-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.9 1.5l2.7-2.6C16.9 3.2 14.7 2.2 12 2.2 6.6 2.2 2.2 6.6 2.2 12s4.4 9.8 9.8 9.8c5.7 0 9.4-4 9.4-9.6 0-.6-.1-1.1-.2-1.6H12Z"
    />
    <path
      fill="#34A853"
      d="M3.3 7.4l3.2 2.3C7.4 7.7 9.5 6 12 6c1.9 0 3.1.8 3.9 1.5l2.7-2.6C16.9 3.2 14.7 2.2 12 2.2 8.2 2.2 4.9 4.3 3.3 7.4Z"
    />
    <path
      fill="#FBBC05"
      d="M12 21.8c2.6 0 4.8-.9 6.4-2.4l-3-2.5c-.8.6-1.9 1-3.4 1-3.2 0-5.4-2.1-5.8-4.9l-3.2 2.5c1.6 3.7 5 6.3 9 6.3Z"
    />
    <path
      fill="#4285F4"
      d="M21.4 12.2c0-.6-.1-1.1-.2-1.6H12v3.9h5.5c-.3 1.4-1.1 2.5-2.1 3.2l3 2.5c1.8-1.6 3-4.1 3-8Z"
    />
  </svg>
);

const GITHUB_ICON = (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
    <path
      fillRule="evenodd"
      clipRule="evenodd"
      d="M12 2C6.5 2 2 6.5 2 12c0 4.4 2.9 8.2 6.8 9.5.5.1.7-.2.7-.5v-1.7c-2.8.6-3.4-1.3-3.4-1.3-.5-1.2-1.1-1.5-1.1-1.5-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.5 2.3 1.1 2.9.8.1-.6.4-1.1.6-1.3-2.2-.3-4.6-1.1-4.6-5 0-1.1.4-2 1-2.7-.1-.3-.4-1.3.1-2.7 0 0 .8-.3 2.8 1a9.6 9.6 0 0 1 5 0c1.9-1.3 2.7-1 2.7-1 .5 1.4.2 2.4.1 2.7.6.7 1 1.6 1 2.7 0 3.8-2.3 4.7-4.6 4.9.4.3.7.9.7 1.9v2.7c0 .3.2.6.7.5A10 10 0 0 0 22 12c0-5.5-4.5-10-10-10Z"
    />
  </svg>
);

function getPasswordStrength(value: string): { score: number; label: string } {
  if (!value) return { score: 0, label: STRENGTH_LABELS[0] };
  let score = 0;
  if (value.length >= 8) score += 1;
  if (UPPER_RE.test(value) && LOWER_RE.test(value)) score += 1;
  if (DIGIT_RE.test(value)) score += 1;
  if (SPECIAL_RE.test(value) || value.length >= 12) score += 1;
  const clamped = Math.max(1, Math.min(4, score));
  return { score: clamped, label: STRENGTH_LABELS[clamped] };
}

function getStrengthBarColor(score: number, barIdx: number): string {
  if (barIdx >= score) return "bg-line";
  if (score === 1) return "bg-danger";
  if (score === 2) return "bg-warn";
  return "bg-safe";
}

export function AuthShell({ mode }: { mode: AuthMode }) {
  const isSignup = mode === "signup";
  const alternateHref = isSignup ? "/login" : "/signup";

  const [showPassword, setShowPassword] = useState(false);
  const [notice, setNotice] = useState<NoticeState | null>(null);
  const redirectingToDashboardRef = useRef(false);

  const {
    register,
    handleSubmit,
    watch,
    formState: { errors, isSubmitting },
  } = useForm<AuthFormValues>({
    resolver: zodResolver(isSignup ? SignupFormSchema : LoginFormSchema) as never,
    defaultValues: {
      fullName: "",
      email: "",
      password: "",
      remember: true,
    },
  });

  const passwordValue = watch("password");

  useEffect(() => {
    let active = true;

    const redirectIfAuthenticated = async () => {
      if (redirectingToDashboardRef.current) return;
      const res = await fetch("/api/me", {
        credentials: "same-origin",
        cache: "no-store",
      }).catch(() => null);
      if (!res || !active || redirectingToDashboardRef.current) return;
      if (res.ok) {
        window.location.replace("/");
      }
    };

    const handlePageShow = (event: PageTransitionEvent) => {
      if (event.persisted) {
        void redirectIfAuthenticated();
      }
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void redirectIfAuthenticated();
      }
    };

    window.addEventListener("pageshow", handlePageShow);
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      active = false;
      window.removeEventListener("pageshow", handlePageShow);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, []);

  const strength = isSignup ? getPasswordStrength(passwordValue) : null;

  const onValidSubmit = async (values: AuthFormValues) => {
    setNotice(null);
    if (!isSignup) {
      try {
        const { error } = await authClient.signIn.email({
          email: values.email.trim(),
          password: values.password,
          rememberMe: values.remember,
        });
        if (error) {
          setNotice({
            tone: "error",
            message: error.message || "Invalid email or password.",
          });
          return;
        }
        redirectingToDashboardRef.current = true;
        window.location.assign(DASHBOARD_URL);
      } catch (err) {
        setNotice({
          tone: "error",
          message: err instanceof Error ? err.message : "Unable to sign in right now.",
        });
      }
      return;
    }

    try {
      const { error } = await authClient.signUp.email({
        email: values.email.trim(),
        password: values.password,
        name: values.fullName.trim(),
      });
      if (error) {
        setNotice({
          tone: "error",
          message: error.message || "Could not create account.",
        });
        return;
      }
      redirectingToDashboardRef.current = true;
      window.location.assign(DASHBOARD_URL);
    } catch (err) {
      setNotice({
        tone: "error",
        message: err instanceof Error ? err.message : "Unable to create account right now.",
      });
    }
  };

  const onInvalidSubmit = () => {
    setNotice({
      tone: "error",
      message: isSignup
        ? "Enter your full name, a valid work email, and a password of at least 8 characters."
        : errors.email
          ? "Enter a valid email address and your password to sign in."
          : "Enter your password to sign in.",
    });
  };

  return (
    <div className="bg-canvas text-ink flex min-h-svh flex-col text-[14px]">
      <header className="border-line bg-canvas h-14 shrink-0 border-b">
        <div className="mx-auto flex h-full w-full max-w-[1040px] items-center justify-between gap-4 px-4 sm:px-6">
          <CyberLedgerLogo size={22} href="/" />

          <nav aria-label="Authentication navigation" className="flex items-center gap-2">
            <Link
              href="/"
              className="text-ink-secondary hover:bg-surface hover:text-ink hidden h-8 items-center rounded-md px-3 text-[13px] font-medium transition-colors sm:inline-flex"
            >
              Back to home
            </Link>
            <Link
              href={alternateHref}
              className="border-line bg-panel text-ink hover:border-line-hover hover:bg-surface inline-flex h-8 items-center rounded-md border px-3 text-[13px] font-medium transition-colors"
            >
              {isSignup ? "Sign in" : "Create account"}
            </Link>
          </nav>
        </div>
      </header>

      <main className="flex flex-1 flex-col items-center justify-start px-4 py-6 sm:justify-center sm:px-6 sm:py-10">
        <div className="w-full max-w-[420px]">
          <section
            aria-labelledby="authHeading"
            className="border-line bg-panel rounded-lg border p-5 sm:p-7"
          >
            <div
              role="tablist"
              aria-label="Authentication mode"
              className="border-line bg-well grid grid-cols-2 gap-1 rounded-md border p-1"
            >
              <Link
                href="/login"
                role="tab"
                aria-selected={!isSignup}
                className={`flex h-8 items-center justify-center rounded text-[13px] font-medium transition-colors ${
                  !isSignup ? "bg-surface text-ink shadow-xs" : "text-ink-secondary hover:text-ink"
                }`}
              >
                Sign in
              </Link>
              <Link
                href="/signup"
                role="tab"
                aria-selected={isSignup}
                className={`flex h-8 items-center justify-center rounded text-[13px] font-medium transition-colors ${
                  isSignup ? "bg-surface text-ink shadow-xs" : "text-ink-secondary hover:text-ink"
                }`}
              >
                Create account
              </Link>
            </div>

            <div className="mt-6">
              <h1
                id="authHeading"
                className="text-ink text-[20px] leading-tight font-semibold tracking-[-0.025em]"
              >
                {isSignup ? "Create your cyberLedger account" : "Sign in to cyberLedger"}
              </h1>
            </div>

            <div className="mt-5 flex flex-col gap-2.5">
              <button
                type="button"
                onClick={() =>
                  setNotice({
                    tone: "info",
                    message: `Connect your Google OAuth client to enable one-click ${
                      isSignup ? "sign up" : "sign in"
                    }.`,
                  })
                }
                className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover flex h-10 w-full cursor-pointer items-center justify-center gap-2.5 rounded-md border px-3.5 text-[13.5px] font-medium transition-colors"
              >
                {GOOGLE_ICON}
                <span>{isSignup ? "Sign up with Google" : "Sign in with Google"}</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  setNotice({
                    tone: "info",
                    message: `Connect your GitHub OAuth client to enable one-click ${
                      isSignup ? "sign up" : "sign in"
                    }.`,
                  })
                }
                className="border-line bg-surface text-ink hover:border-line-hover hover:bg-surface-hover flex h-10 w-full cursor-pointer items-center justify-center gap-2.5 rounded-md border px-3.5 text-[13.5px] font-medium transition-colors"
              >
                {GITHUB_ICON}
                <span>{isSignup ? "Sign up with GitHub" : "Sign in with GitHub"}</span>
              </button>
            </div>

            <div className="text-ink-muted my-5 flex items-center gap-3 text-[12px]">
              <span className="bg-line h-px flex-1" aria-hidden="true" />
              <span>{isSignup ? "or sign up with email" : "or continue with email"}</span>
              <span className="bg-line h-px flex-1" aria-hidden="true" />
            </div>

            <form
              onSubmit={(e) => void handleSubmit(onValidSubmit, onInvalidSubmit)(e)}
              noValidate
              className="flex flex-col gap-4"
            >
              {isSignup ? (
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="fullName" className="text-ink-soft text-[12.5px] font-medium">
                    Full name
                  </label>
                  <input
                    id="fullName"
                    type="text"
                    autoComplete="name"
                    placeholder="Alex Rivera"
                    aria-invalid={Boolean(errors.fullName) || undefined}
                    {...register("fullName")}
                    className={`bg-well text-ink placeholder:text-ink-muted focus:border-line-strong h-10 w-full rounded-md border px-3 text-[13.5px] focus:outline-none ${
                      errors.fullName ? "border-danger" : "border-line"
                    }`}
                  />
                </div>
              ) : null}

              <div className="flex flex-col gap-1.5">
                <label htmlFor="email" className="text-ink-soft text-[12.5px] font-medium">
                  {isSignup ? "Work email" : "Email"}
                </label>
                <input
                  id="email"
                  type="email"
                  autoComplete="email"
                  placeholder="you@company.com"
                  required
                  aria-invalid={Boolean(errors.email) || undefined}
                  {...register("email")}
                  className={`bg-well text-ink placeholder:text-ink-muted focus:border-line-strong h-10 w-full rounded-md border px-3 text-[13.5px] focus:outline-none ${
                    errors.email ? "border-danger" : "border-line"
                  }`}
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="password" className="text-ink-soft text-[12.5px] font-medium">
                    Password
                  </label>
                  {!isSignup ? (
                    <button
                      type="button"
                      onClick={() =>
                        setNotice({
                          tone: "info",
                          message:
                            "Connect your authentication backend to send password reset links.",
                        })
                      }
                      className="text-ink-secondary hover:text-ink cursor-pointer text-[12px] transition-colors"
                    >
                      Forgot password?
                    </button>
                  ) : null}
                </div>

                <div className="relative">
                  <input
                    id="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete={isSignup ? "new-password" : "current-password"}
                    placeholder={isSignup ? "At least 8 characters" : "Enter your password"}
                    required
                    aria-invalid={Boolean(errors.password) || undefined}
                    {...register("password")}
                    className={`bg-well text-ink placeholder:text-ink-muted focus:border-line-strong h-10 w-full rounded-md border pr-10 pl-3 text-[13.5px] focus:outline-none ${
                      errors.password ? "border-danger" : "border-line"
                    }`}
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    aria-pressed={showPassword}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="text-ink-muted hover:text-ink absolute inset-y-0 right-0 flex w-10 cursor-pointer items-center justify-center transition-colors"
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </div>

                {strength ? (
                  <div aria-live="polite" className="mt-1 flex items-center justify-between gap-3">
                    <div aria-hidden="true" className="grid flex-1 grid-cols-4 gap-1.5">
                      {STRENGTH_BAR_INDICES.map((idx) => (
                        <span
                          key={idx}
                          className={`h-1 rounded-full transition-colors ${getStrengthBarColor(strength.score, idx)}`}
                        />
                      ))}
                    </div>
                    <span
                      className={`font-mono text-[11px] ${STRENGTH_LABEL_CLASS[strength.score]}`}
                    >
                      {strength.label}
                    </span>
                  </div>
                ) : null}
              </div>

              {!isSignup ? (
                <label className="text-ink-secondary flex cursor-pointer items-center gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    {...register("remember")}
                    className="border-line bg-well accent-accent h-3.5 w-3.5 rounded"
                  />
                  <span>Keep me signed in for 30 days</span>
                </label>
              ) : null}

              <button
                type="submit"
                disabled={isSubmitting}
                className="bg-ink text-canvas mt-1 flex h-10 w-full cursor-pointer items-center justify-center rounded-md px-4 text-[13.5px] font-medium transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {isSubmitting
                  ? isSignup
                    ? "Creating account..."
                    : "Signing in..."
                  : isSignup
                    ? "Create account"
                    : "Sign in"}
              </button>
            </form>

            {notice ? (
              <div
                role="status"
                aria-live="polite"
                className={`mt-4 flex items-start gap-2.5 rounded-md border px-3 py-2.5 text-[12.5px] leading-[1.45] ${NOTICE_TONE_CLASS[notice.tone]}`}
              >
                <Info className="mt-0.5 h-[15px] w-[15px] shrink-0" aria-hidden="true" />
                <span>
                  {notice.message}
                  {notice.link ? (
                    <>
                      {" "}
                      <a
                        href={notice.link.href}
                        className="font-medium underline underline-offset-2 hover:opacity-80"
                      >
                        {notice.link.label}
                      </a>
                    </>
                  ) : null}
                </span>
              </div>
            ) : null}

            <div className="border-line text-ink-secondary mt-5 flex flex-wrap items-center justify-between gap-2 border-t pt-4 text-[13px]">
              <span>{isSignup ? "Already have an account?" : "New to cyberLedger?"}</span>
              <Link
                href={alternateHref}
                className="text-ink hover:text-accent font-medium transition-colors"
              >
                {isSignup ? "Sign in" : "Create account"}
              </Link>
            </div>
          </section>
        </div>
      </main>
    </div>
  );
}

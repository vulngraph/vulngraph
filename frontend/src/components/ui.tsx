import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode } from "react";
import { useCanGoBack, useRouter } from "@tanstack/react-router";
import { bandLabel } from "../lib/format";

// Small design-system primitives, styled from the tokens in index.css.

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`glass min-w-0 rounded-card p-4 ${className}`}>{children}</div>;
}

export function PageHeader({ title, subtitle }: { title: string; subtitle?: string }) {
  return (
    <div className="mb-5 min-w-0 sm:mb-6">
      <h1 className="font-display text-[20px] leading-7 font-semibold tracking-tight text-text sm:text-[22px] sm:leading-[30px]">{title}</h1>
      {subtitle && <p className="mt-1.5 text-[13px] leading-relaxed text-text-3">{subtitle}</p>}
    </div>
  );
}

// BackLink goes back in history when the previous entry is in-app (preserving
// the parent list's filters), and falls back to a plain navigation otherwise.
export function BackLink({ to, label }: { to: string; label: string }) {
  const router = useRouter();
  const canGoBack = useCanGoBack();
  return (
    <button
      type="button"
      onClick={() => {
        if (canGoBack) router.history.back();
        else router.navigate({ to });
      }}
      className="mb-3 inline-block text-[12px] text-text-3 hover:text-text-2"
    >
      ← {label}
    </button>
  );
}

// Chip is the one status badge: 4px radius, hairline tinted border, 11px
// uppercase, colours from the --st-* tokens so every tone clears AA in every
// theme. "unk" is for missing data — dashed and hatched so it never passes for
// "none" (measured clean) or "ok".
export type ChipTone = "crit" | "high" | "med" | "low" | "ok" | "info" | "unk" | "none";

export function Chip({
  tone,
  children,
  title,
  className = "",
}: {
  tone: ChipTone;
  children: ReactNode;
  title?: string;
  className?: string;
}) {
  return (
    <span className={`chip chip-${tone} ${className}`} title={title}>
      {children}
    </span>
  );
}

const severityTone: Record<string, ChipTone> = {
  critical: "crit",
  high: "high",
  medium: "med",
  low: "low",
  info: "none",
};

// label overrides the text when the badge's colour comes from a scale the
// sensor's own word does not belong to (a Falco priority such as "notice").
export function SeverityBadge({ severity, label }: { severity: string; label?: string }) {
  return <Chip tone={severityTone[severity] ?? "none"}>{label ?? severity}</Chip>;
}

// ScoreBadge shows the enriched contextual risk score (0–100), coloured by its
// band. This is the value findings lead on; raw severity is secondary.
export function ScoreBadge({ score, band }: { score: number; band?: string }) {
  // Pill shape — no border, rounded-full, score leads
  const bg: Record<string, string> = {
    page:     "chip-crit",
    high:     "chip-high",
    pipeline: "chip-med",
    monitor:  "chip-low",
  };
  const cls = bg[band ?? ""] ?? bg.monitor;
  // The circle carries no text of its own beyond the number — give it a title
  // so hovering explains what the number/colour mean, since most call sites
  // don't add their own label next to it (Assets.tsx is the exception).
  const label = bandLabel(band);
  const title = score > 0
    ? `Risk score ${score}${label ? ` — ${label}` : ""}`
    : "No risk score";
  return (
    <span title={title} className={`inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border text-[12px] font-bold tabular-nums ${cls}`}>
      {score > 0 ? score : "—"}
    </span>
  );
}

export type StatusTone = "ok" | "warning" | "error";

const statusDotColor: Record<StatusTone, string> = {
  ok: "bg-[var(--st-ok-fg)]",
  warning: "bg-[var(--st-med-fg)]",
  error: "bg-[var(--st-crit-fg)]",
};

export function StatusDot({ tone, label }: { tone: StatusTone; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px] text-text-2">
      <span className={`h-1.5 w-1.5 rounded-full ${statusDotColor[tone]}`} />
      {label}
    </span>
  );
}

export function Empty({ message }: { message: string }) {
  return (
    <div className="rounded-card border border-border-subtle bg-card p-6 text-center shadow-card sm:p-10">
      <div className="mx-auto mb-3 flex h-8 w-8 items-center justify-center rounded-full border border-border-subtle bg-surface-2">
        <span className="text-sm text-text-3">—</span>
      </div>
      <p className="text-[13px] leading-5 break-words text-text-3">{message}</p>
    </div>
  );
}

// Skeleton is one placeholder bar. Loading states draw the shape of what is
// coming instead of a word, so the page does not jump when data lands.
export function Skeleton({ className = "" }: { className?: string }) {
  return <span aria-hidden="true" className={`vg-skel block ${className}`} />;
}

// Loading is the default loading state: a few skeleton rows, announced once to
// screen readers as "Loading…".
export function Loading({ rows = 4, label = "Loading…" }: { rows?: number; label?: string }) {
  return (
    <div aria-busy="true" className="space-y-2.5 py-4" data-testid="loading">
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className={i === 0 ? "h-4 w-2/5" : "h-9 w-full"} />
      ))}
    </div>
  );
}

// PageSkeleton stands in for a whole page while its code or first data loads:
// a title, a row of stat cards and a table.
export function PageSkeleton({ label = "Loading…" }: { label?: string }) {
  return (
    <div aria-busy="true" data-testid="page-skeleton">
      <span className="sr-only">{label}</span>
      <Skeleton className="mb-2 h-6 w-48" />
      <Skeleton className="mb-6 h-4 w-80 max-w-full" />
      <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-20 rounded-card" />)}
      </div>
      <div className="space-y-2">
        {[0, 1, 2, 3, 4, 5].map((i) => <Skeleton key={i} className="h-10" />)}
      </div>
    </div>
  );
}

// DetailSkeleton stands in for a finding or asset page while its record
// loads: the title, its chips, and the two columns of cards below.
export function DetailSkeleton({ label = "Loading…" }: { label?: string }) {
  return (
    <div aria-busy="true" data-testid="detail-skeleton">
      <span className="sr-only">{label}</span>
      <Skeleton className="mb-3 h-7 w-3/5" />
      <div className="mb-6 flex gap-2">
        {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-5 w-16" />)}
      </div>
      <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
        <div className="space-y-4">
          <Skeleton className="h-40 rounded-card" />
          <Skeleton className="h-28 rounded-card" />
        </div>
        <div className="space-y-4">
          <Skeleton className="h-24 rounded-card" />
          <Skeleton className="h-24 rounded-card" />
        </div>
      </div>
    </div>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return (
    <div className="rounded-card border border-[var(--st-crit-bd)] bg-[var(--st-crit-bg)] p-4 text-[13px] leading-5 break-words text-[var(--st-crit-fg)]">
      {message}
    </div>
  );
}

// KevBadge is the one canonical rendering of "this is a CISA Known Exploited
// Vulnerability" — a link to the catalog plus an explanatory title, so the
// meaning survives even if the reader has never heard "KEV" before. Every
// KEV marker renders through this, so none is a bare or title-only pill.
export function KevBadge({ className = "" }: { className?: string }) {
  return (
    <a
      href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
      target="_blank"
      rel="noopener noreferrer"
      onClick={(e) => e.stopPropagation()}
      title="CISA Known Exploited Vulnerability — view catalog"
      className={`chip chip-crit hover:border-[var(--st-crit-fg)] ${className}`}
    >
      KEV
    </a>
  );
}

type ButtonVariant = "primary" | "ghost" | "danger";

const buttonVariant: Record<ButtonVariant, string> = {
  primary: "btn-teal border-transparent",
  ghost: "border-border-strong bg-[var(--graph-btn-bg)] text-text-2 hover:bg-surface-2 hover:text-text",
  danger: "border-[var(--st-crit-bd)] bg-[var(--st-crit-bg)] text-[var(--st-crit-fg)] hover:border-[var(--st-crit-fg)]",
};

export function Button({
  variant = "ghost",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant }) {
  return (
    <button
      {...props}
      className={`rounded-btn border px-2.5 py-1 text-[13px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${buttonVariant[variant]} ${className}`}
    />
  );
}

// Field is a labelled input for the small admin forms. textarea renders a
// multi-line control (used for pasted keys/JSON).
export function Field({
  label,
  textarea,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & { label: string; textarea?: boolean }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11px] font-medium uppercase tracking-wider text-text-3">{label}</span>
      {textarea ? (
        <textarea
          {...(props as InputHTMLAttributes<HTMLTextAreaElement>)}
          className="graph-input min-h-[4rem] w-full font-mono text-[12px]"
        />
      ) : (
        <input
          {...props}
          className="graph-input w-full"
        />
      )}
    </label>
  );
}

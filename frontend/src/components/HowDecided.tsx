import type { ReactNode } from "react";

// HowDecided is the collapsed "How this was decided" section of a finding:
// the true-severity reasoning, the risk story and the decision trace sit here,
// below the facts the Where card and the score factors lead with.
export function HowDecided({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <details className={`min-w-0 rounded-lg border border-border-subtle bg-surface ${className}`} data-testid="how-decided">
      <summary className="cursor-pointer select-none px-3 py-2 text-[11px] uppercase tracking-wide text-text-2 hover:text-text">
        How this was decided
      </summary>
      <div className="flex min-w-0 flex-col gap-3 px-3 pb-3 pt-1">{children}</div>
    </details>
  );
}

import { useState } from "react";
import { copyText } from "../lib/clipboard";

export function ContinueWithAgent({ findingId }: { findingId: string }) {
  const [status, setStatus] = useState<"idle" | "copied" | "error">("idle");
  const prompt = `Investigate and prepare a source/IaC fix for Vulngraph finding ${findingId}. Use the Vulngraph MCP prompt "fix-finding" (or call get_finding_context and plan_code_fix), ask me if repo, path, environment, or requirements are unclear, follow the plan's approval gate, open a PR without merging it, and link it with link_pull_request.`;
  const copy = async () => {
    setStatus(await copyText(prompt) ? "copied" : "error");
  };
  return (
    <span className="inline-flex items-center gap-2">
      <button type="button" onClick={copy} className="rounded-lg border border-border-subtle px-3 py-1.5 text-[11px] font-medium text-teal transition-colors hover:bg-teal/10">
        Continue with my agent
      </button>
      {status === "copied" && <span role="status" className="text-[11px] text-text-3">Copied prompt</span>}
      {status === "error" && <span role="alert" className="text-[11px] text-red">Could not copy prompt. Select and copy it below.<textarea aria-label="Agent prompt" readOnly value={prompt} onFocus={(e) => e.currentTarget.select()} className="block w-full min-w-64 rounded border border-border-subtle bg-surface p-2 text-text" rows={5} /></span>}
    </span>
  );
}

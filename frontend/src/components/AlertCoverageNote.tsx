// AlertCoverageNote says when a repository's code-scanning or secret-scanning
// alerts were not read this sweep. The repository's own setting
// ("secret_scanning: enabled") says what GitHub scans, not that Vulngraph read
// the alerts, so a repository whose alerts are unknown must not look clean.
const FAMILIES: { key: string; label: string }[] = [
  { key: "code_scanning_alerts", label: "Code-scanning alerts" },
  { key: "secret_scanning_alerts", label: "Secret-scanning alerts" },
];

export function AlertCoverageNote({ metadata }: { metadata?: Record<string, string> }) {
  const unread = FAMILIES.filter((f) => metadata?.[f.key] === "unknown");
  if (unread.length === 0) return null;
  return (
    <div role="note" className="mb-3 rounded border border-amber/30 bg-amber/5 px-3 py-2 text-[11px] text-amber">
      {unread.map((f) => (
        <p key={f.key}>
          <span className="font-medium">{f.label} were not read</span>
          {metadata?.[`${f.key}_reason`] ? `: ${metadata[`${f.key}_reason`]}` : ""}. The findings shown for this
          repository may be incomplete; that is not a clean result.
        </p>
      ))}
    </div>
  );
}

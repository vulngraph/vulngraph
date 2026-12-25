// AlertCoverageNote says when a repository's code-scanning or secret-scanning
// alerts were not read this sweep, or when nothing scans the repository for
// them at all (not_enabled: the feature is off, for example GitHub Code
// Security disabled on a private repository). The repository's own setting
// ("secret_scanning: enabled") says what GitHub scans, not that Vulngraph read
// the alerts, so neither case may look like a clean result.
const FAMILIES: { key: string; label: string; scan: string }[] = [
  { key: "code_scanning_alerts", label: "Code-scanning alerts", scan: "Code scanning" },
  { key: "secret_scanning_alerts", label: "Secret-scanning alerts", scan: "Secret scanning" },
];

export function AlertCoverageNote({ metadata }: { metadata?: Record<string, string> }) {
  const unread = FAMILIES.filter((f) => metadata?.[f.key] === "unknown");
  const off = FAMILIES.filter((f) => metadata?.[f.key] === "not_enabled");
  if (unread.length === 0 && off.length === 0) return null;
  const reason = (key: string) => (metadata?.[`${key}_reason`] ? `: ${metadata[`${key}_reason`]}` : "");
  return (
    <div role="note" className="mb-3 rounded border border-amber/30 bg-amber/5 px-3 py-2 text-[11px] text-amber">
      {unread.map((f) => (
        <p key={f.key}>
          <span className="font-medium">{f.label} were not read</span>
          {reason(f.key)}. The findings shown for this repository may be incomplete; that is not a clean result.
        </p>
      ))}
      {off.map((f) => (
        <p key={f.key}>
          <span className="font-medium">{f.scan} is not enabled</span>
          {reason(f.key)}. Nothing scans this repository for these alerts, so having none is not a clean result.
        </p>
      ))}
    </div>
  );
}

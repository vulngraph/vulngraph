// urgentChips turns a must-fix reason (internal/app/enrich mustFixReason and
// the leaked-credential reasons in mustfix.go) into the short "why urgent"
// chips an Urgent row shows. Each chip names evidence the reason states; a
// reason that states none yields no chip, and the full reason stays on the row.
export function urgentChips(reason: string | undefined): string[] {
  if (!reason) return [];
  const r = reason.toLowerCase();
  const chips: string[] = [];
  if (!r.includes("not reachable from the internet") && /internet-reachable|internet-exposed|modeled internet path/.test(r)) {
    chips.push("reach");
  }
  if (r.includes("known-exploited")) chips.push("KEV");
  if (/active compromise|observed threat/.test(r)) chips.push("active threat");
  if (r.includes("active privilege-escalation path")) chips.push("privilege escalation");
  const blast = /blast radius (\d+)/.exec(r);
  if (blast && Number(blast[1]) >= 5) chips.push(`blast ${blast[1]}`);
  if (r.includes("live credential exposed")) chips.push("leaked live key");
  else if (r.includes("credential exposed in")) chips.push("leaked key, validity unknown");
  return chips;
}

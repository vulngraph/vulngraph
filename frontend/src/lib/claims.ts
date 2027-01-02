// Declared knowledge claims: the relations, their value shapes, and the
// client-side checks. The checks mirror internal/app/note/claim.go so a bad
// value is caught before the round trip; the server stays the authority.
import type { AddNoteRequest, Note, NoteGap, NoteRelation, NoteSubjectKind } from "./api";

// Environment is declared by the inline finding card, not the general form.
export type ClaimRelation = Exclude<NoteRelation, "note" | "environment">;

export const CLAIM_RELATIONS: ClaimRelation[] = [
  "deploys_from",
  "module_source",
  "accountable_team",
  "reviewers",
  "runbook",
  "tracker",
  "escalation",
  "ground_rule",
];

export const RELATION_LABEL: Record<ClaimRelation, string> = {
  deploys_from: "Deploys from",
  module_source: "Module source",
  accountable_team: "Accountable team",
  reviewers: "Reviewers",
  runbook: "Runbook",
  tracker: "Tracker",
  escalation: "Escalation channel",
  ground_rule: "Ground rule",
};

export const TRACKER_SYSTEMS = ["linear", "jira", "github", "other"] as const;

const MAX_FIELD = 256;
const MAX_RULE = 500;
const MAX_TEAMS = 10;
const MAX_AUDIENCE = 50;
export const AUDIENCE_ALL = "*";
export const ESTATE_ID = "estate";

const REPO = /^[A-Za-z0-9][A-Za-z0-9_.-]*\/[A-Za-z0-9_.-]+$/;
const REF = /^[A-Za-z0-9._/@+-]+$/;
// Control (Cc) and invisible formatting (Cf) characters, which the server rejects.
const HIDDEN = /[\p{Cc}\p{Cf}]/u;
const ACCOUNT = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/;

// Repo and team claims describe a deployed thing, so they attach to an asset or
// an account, never the estate.
export function subjectKindsFor(relation: ClaimRelation): Array<"estate" | "account" | "asset"> {
  switch (relation) {
    case "deploys_from":
    case "module_source":
    case "accountable_team":
    case "reviewers":
      return ["account", "asset"];
    default:
      return ["estate", "account", "asset"];
  }
}

export type ClaimForm = {
  relation: ClaimRelation;
  subjectKind: "estate" | "account" | "asset";
  subjectId: string;
  repo: string;
  path: string;
  ref: string;
  team: string;
  teams: string;
  url: string;
  system: (typeof TRACKER_SYSTEMS)[number];
  key: string;
  channel: string;
  text: string;
  audienceMode: "none" | "all" | "accounts";
  audienceAccounts: string;
};

export const EMPTY_CLAIM_FORM: ClaimForm = {
  relation: "deploys_from",
  subjectKind: "asset",
  subjectId: "",
  repo: "",
  path: "",
  ref: "",
  team: "",
  teams: "",
  url: "",
  system: "linear",
  key: "",
  channel: "",
  text: "",
  audienceMode: "none",
  audienceAccounts: "",
};

// splitItems reads a comma- or newline-separated list, trimmed, blanks dropped.
export function splitItems(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function fieldError(name: string, s: string): string | null {
  if (!s) return `${name} is required`;
  if ([...s].length > MAX_FIELD) return `${name} may be at most ${MAX_FIELD} characters`;
  if (HIDDEN.test(s)) return `${name} must not contain control or invisible formatting characters`;
  return null;
}

export function httpsURLError(raw: string): string | null {
  const bad = fieldError("url", raw);
  if (bad) return bad;
  try {
    const u = new URL(raw);
    if (u.protocol === "https:" && u.host && !u.username && !u.password) return null;
  } catch {
    /* falls through */
  }
  return "url must be an https URL without credentials";
}

export function pathError(path: string): string | null {
  if (!path) return null;
  const bad = fieldError("path", path);
  if (bad) return bad;
  if (path.startsWith("/") || path.includes("\\") || path.split("/").includes("..")) {
    return "path must be relative to the repo and contain no ..";
  }
  return null;
}

export function audienceAccountsError(raw: string): string | null {
  const items = splitItems(raw);
  if (items.length === 0) return "list at least one account, or pick another audience";
  if (items.length > MAX_AUDIENCE) return `audience may hold at most ${MAX_AUDIENCE} entries`;
  if (items.some((a) => !ACCOUNT.test(a))) return "audience entries are account ids";
  return null;
}

// parseAcceptAudience reads the audience a reviewer types when accepting a claim:
// blank is unscoped admins only, * is every credential, otherwise account ids.
export function parseAcceptAudience(raw: string): { audience: string[]; error: string | null } {
  const items = splitItems(raw);
  if (items.includes(AUDIENCE_ALL)) return { audience: [AUDIENCE_ALL], error: null };
  if (items.length > MAX_AUDIENCE) return { audience: [], error: `audience may hold at most ${MAX_AUDIENCE} entries` };
  if (items.some((a) => !ACCOUNT.test(a))) return { audience: [], error: "audience entries are account ids, or *" };
  return { audience: items, error: null };
}

export type ClaimErrors = Partial<Record<keyof ClaimForm, string>>;

export function validateClaim(f: ClaimForm): ClaimErrors {
  const e: ClaimErrors = {};
  const set = (k: keyof ClaimForm, msg: string | null) => {
    if (msg) e[k] = msg;
  };
  if (f.subjectKind === "account" && !ACCOUNT.test(f.subjectId.trim())) {
    e.subjectId = "not a valid account id";
  }
  if (f.subjectKind === "asset" && (!f.subjectId.trim() || f.subjectId.length > 512)) {
    e.subjectId = "an asset id is required";
  }
  switch (f.relation) {
    case "deploys_from":
    case "module_source": {
      const repo = f.repo.trim();
      set("repo", fieldError("repo", repo) ?? (REPO.test(repo) && !/\/\.\.?$/.test(repo) ? null : "repo must be owner/name"));
      set("path", pathError(f.path.trim()));
      const ref = f.ref.trim();
      if (ref) {
        set("ref", fieldError("ref", ref) ?? (REF.test(ref) ? null : "ref may hold only letters, digits and . _ / @ + -"));
      }
      break;
    }
    case "accountable_team":
      set("team", fieldError("team", f.team.trim()));
      break;
    case "reviewers": {
      const teams = splitItems(f.teams);
      if (teams.length < 1 || teams.length > MAX_TEAMS) {
        e.teams = `teams must hold 1 to ${MAX_TEAMS} teams`;
      } else {
        set("teams", teams.map((t) => fieldError("teams", t)).find(Boolean) ?? null);
      }
      break;
    }
    case "runbook":
      set("url", httpsURLError(f.url.trim()));
      break;
    case "tracker":
      set("key", fieldError("key", f.key.trim()));
      break;
    case "escalation":
      set("channel", fieldError("channel", f.channel.trim()));
      break;
    case "ground_rule": {
      const text = f.text.trim();
      if (!text) e.text = "text is required";
      else if ([...text].length > MAX_RULE) e.text = `text may be at most ${MAX_RULE} characters`;
      else if (/[\p{Cc}\p{Cf}]/u.test(text.replace(/\n/g, ""))) e.text = "text must not contain control or invisible formatting characters";
    }
  }
  if (f.audienceMode === "accounts") set("audienceAccounts", audienceAccountsError(f.audienceAccounts));
  return e;
}

function claimValue(f: ClaimForm): Record<string, unknown> {
  switch (f.relation) {
    case "deploys_from":
    case "module_source":
      return {
        repo: f.repo.trim(),
        ...(f.path.trim() && { path: f.path.trim() }),
        ...(f.ref.trim() && { ref: f.ref.trim() }),
      };
    case "accountable_team":
      return { team: f.team.trim() };
    case "reviewers":
      return { teams: splitItems(f.teams) };
    case "runbook":
      return { url: f.url.trim() };
    case "tracker":
      return { system: f.system, key: f.key.trim() };
    case "escalation":
      return { channel: f.channel.trim() };
    case "ground_rule":
      return { text: f.text.trim() };
  }
}

export function audienceOf(f: ClaimForm): string[] {
  if (f.audienceMode === "all") return [AUDIENCE_ALL];
  if (f.audienceMode === "accounts") return splitItems(f.audienceAccounts);
  return [];
}

// buildClaimRequest turns a validated form into the POST /api/notes body.
export function buildClaimRequest(f: ClaimForm, expiresAt: string, verifyBy: string): AddNoteRequest {
  return {
    subject_kind: f.subjectKind as NoteSubjectKind,
    subject_id: f.subjectKind === "estate" ? ESTATE_ID : f.subjectId.trim(),
    relation: f.relation,
    value: claimValue(f),
    audience: audienceOf(f),
    verify_by: verifyBy,
    expires_at: expiresAt,
  };
}

// gapPrefill is the form a gap's Declare button opens. When the account's own IaC
// supports a deploys_from claim it is that claim, on the account (the evidence
// the account has is what lets it be checked); otherwise it is a deploys_from on
// the asset, for the person to fill in.
export function gapPrefill(g: Pick<NoteGap, "subject_id" | "suggestion">): Partial<ClaimForm> {
  const v = (g.suggestion?.value ?? {}) as Record<string, unknown>;
  if (g.suggestion && typeof v.repo === "string") {
    return {
      relation: "deploys_from",
      subjectKind: "account",
      subjectId: g.suggestion.account,
      repo: v.repo,
      path: typeof v.path === "string" ? v.path : "",
    };
  }
  return { relation: "deploys_from", subjectKind: "asset", subjectId: g.subject_id };
}

// audienceSummary says who can read a claim: the list rows and the form preview.
export function audienceSummary(audience: string[]): string {
  if (audience.length === 0) return "unscoped admins only";
  if (audience.includes(AUDIENCE_ALL)) return "every credential, including account-limited agent keys";
  return `unscoped admins and agent keys limited to accounts ${audience.join(", ")}`;
}

// audienceLabel is the short form for a list row.
export function audienceLabel(audience: string[]): string {
  if (audience.length === 0) return "unscoped admins only";
  if (audience.includes(AUDIENCE_ALL)) return "every credential";
  return audience.join(", ");
}

// valueParts renders a claim's typed value as labelled text, per relation. A
// runbook is the one link; its href is only set for an https URL.
export type ValuePart = { label: string; text: string; href?: string };

export function valueParts(n: Pick<Note, "relation" | "value">): ValuePart[] {
  const v = (n.value ?? {}) as Record<string, unknown>;
  const s = (k: string) => (typeof v[k] === "string" ? (v[k] as string) : "");
  // Environment is added by the notes API; generated types may lag the server.
  switch (n.relation as string) {
    case "environment":
      return [{ label: "environment", text: s("label") === s("tier") || !s("tier") ? s("label") : `${s("label")} (→ ${s("tier")})` }];
    case "deploys_from":
    case "module_source":
      return [
        { label: "repo", text: s("repo") },
        ...(s("path") ? [{ label: "path", text: s("path") }] : []),
        ...(s("ref") ? [{ label: "ref", text: s("ref") }] : []),
      ];
    case "accountable_team":
      return [{ label: "team", text: s("team") }];
    case "reviewers":
      return [{ label: "teams", text: Array.isArray(v.teams) ? v.teams.join(", ") : "" }];
    case "runbook":
      return [{ label: "url", text: s("url"), href: s("url").startsWith("https://") ? s("url") : undefined }];
    case "tracker":
      return [{ label: "tracker", text: `${s("system")} ${s("key")}`.trim() }];
    case "escalation":
      return [{ label: "channel", text: s("channel") }];
    case "ground_rule":
      return [{ label: "rule", text: s("text") }];
    default:
      return [];
  }
}

// checkText is the state of a claim's latest recheck, in words.
export function checkText(n: Pick<Note, "check">, ago: (iso: string) => string): string | null {
  if (!n.check) return null;
  switch (n.check.state) {
    case "fresh":
      return `verified ${ago(n.check.checked_at)}`;
    case "contradicted":
      return "evidence contradicts this — verify first";
    case "unobserved":
      return "Declared (not independently observed)";
    default:
      return "cannot be verified";
  }
}

export function isOverdue(verifyBy: string | null | undefined, now = Date.now()): boolean {
  return !!verifyBy && new Date(verifyBy).getTime() < now;
}

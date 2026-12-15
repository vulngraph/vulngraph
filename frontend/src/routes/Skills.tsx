import { useState } from "react";
import type { PreviewSkillResponse, Skill } from "../lib/api";
import {
  useDeleteSkill,
  useInstallSkill,
  usePreviewSkill,
  useIsAdmin,
  useSkill,
  useSkills,
  useUpdateSkillFlags,
} from "../lib/queries";
import { Button, Card, Empty, ErrorNote, Loading } from "../components/ui";
import { ConfirmButton, FormActions, FormField, SuccessNote } from "../components/form";
import { timeAgo } from "../lib/format";

// How many leading digest characters a person retypes to confirm an update.
const CONFIRM_DIGEST_CHARS = 8;

const shortDigest = (d: string) => d.slice(0, 12);

// Rendered as the Agent skills section inside Settings. Reads are open to any
// signed-in user; installing, enabling and deleting are admin-only, from a
// session. A skill is guidance for agents and grants no permission.
export function SkillsSection() {
  const isAdmin = useIsAdmin();
  const q = useSkills();

  return (
    <div className="space-y-4">
      <p className="text-xs text-text-3">
        Investigation procedures agents load on demand. A skill tells an agent how to investigate; it never grants
        permission. The server still checks every tool call, and a change still needs a person&apos;s approval. Install
        only text you have read: an installed skill is followed by agents like software is run.
      </p>
      {q.isLoading && <Loading />}
      {q.error && <ErrorNote message={`Could not load skills: ${(q.error as Error).message}`} />}
      {q.data && q.data.length === 0 && !q.error && <Empty message="No skills." />}
      {q.data && q.data.length > 0 && (
        <div className="glass overflow-hidden rounded-xl">
          {q.data.map((s) => (
            <SkillRow key={s.name} skill={s} isAdmin={isAdmin} />
          ))}
        </div>
      )}
      {isAdmin && <InstallSkill />}
    </div>
  );
}

function Tag({ children, tone = "plain" }: { children: React.ReactNode; tone?: "plain" | "good" | "warn" }) {
  const cls =
    tone === "good"
      ? "border-emerald/30 bg-emerald/10 text-emerald"
      : tone === "warn"
        ? "border-amber/30 bg-amber/10 text-amber"
        : "border-border-subtle bg-surface text-text-3";
  return <span className={`rounded border px-1.5 py-0.5 text-[11px] ${cls}`}>{children}</span>;
}

function SkillRow({ skill: s, isAdmin }: { skill: Skill; isAdmin: boolean }) {
  const [open, setOpen] = useState(false);
  const flags = useUpdateSkillFlags();
  const del = useDeleteSkill();
  const builtin = s.source === "builtin";
  return (
    <div className="border-b border-border-subtle/40 px-4 py-3 last:border-0">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-medium text-text">{s.name}</span>
            <Tag>{s.source}</Tag>
            <Tag>v{s.version}</Tag>
            <span className="font-mono text-[11px] text-text-3" title={s.digest}>
              {shortDigest(s.digest)}
            </span>
            <Tag tone={s.enabled ? "good" : "plain"}>{s.enabled ? "enabled" : "disabled"}</Tag>
            {s.required && <Tag tone="warn">required</Tag>}
            {s.problem && <Tag tone="warn">not served: {s.problem}</Tag>}
          </div>
          <p className="break-words text-xs text-text-2">{s.description}</p>
          {!builtin && s.installed_at && (
            <p className="text-[11px] text-text-3">
              installed by {s.installed_by} {timeAgo(s.installed_at, "compact")}
            </p>
          )}
          {flags.isError && <ErrorNote message={(flags.error as Error).message} />}
          {del.isError && <ErrorNote message={(del.error as Error).message} />}
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="text-[11px] text-teal hover:underline"
            aria-expanded={open}
          >
            {open ? "Hide procedure" : "Show procedure"}
          </button>
        </div>
        {isAdmin && !builtin && (
          <div className="flex flex-shrink-0 flex-wrap items-center justify-end gap-2">
            <Button
              variant="ghost"
              disabled={flags.isPending}
              onClick={() => flags.mutate({ name: s.name, ifDigest: s.digest, enabled: !s.enabled })}
            >
              {s.enabled ? "Disable" : "Enable"}
            </Button>
            <Button
              variant="ghost"
              disabled={flags.isPending}
              onClick={() => flags.mutate({ name: s.name, ifDigest: s.digest, required: !s.required })}
            >
              {s.required ? "Not required" : "Require"}
            </Button>
            <ConfirmButton label="delete" verb="delete" onConfirm={() => del.mutate(s.name)} isPending={del.isPending} />
          </div>
        )}
      </div>
      {open && <SkillBody name={s.name} />}
    </div>
  );
}

function Detail({ label, items }: { label: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <div className="text-[11px] text-text-3">
      {label}: <span className="font-mono text-text-2">{items.join(", ")}</span>
    </div>
  );
}

// The body is rendered as text in a <pre>: never as HTML or markdown, so a
// skill cannot style, link or script anything in the console.
function SkillBody({ name }: { name: string }) {
  const q = useSkill(name, true);
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorNote message={(q.error as Error).message} />;
  if (!q.data) return null;
  const d = q.data;
  return (
    <div className="mt-2 space-y-2">
      <Detail label="applies to check ids" items={d.applies_to.check_ids} />
      <Detail label="applies to asset types" items={d.applies_to.asset_types} />
      <Detail label="applies to relations" items={d.applies_to.relations} />
      <Detail label="needs tools" items={d.requires_tools} />
      {d.versions.length > 1 && (
        <div className="text-[11px] text-text-3">
          revisions:{" "}
          {d.versions.map((v) => (
            <span key={v.revision} className="mr-2 font-mono" title={v.digest}>
              #{v.revision} {shortDigest(v.digest)}
            </span>
          ))}
        </div>
      )}
      <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded border border-border-subtle bg-surface p-3 font-mono text-[12px] text-text-2">
        {d.body}
      </pre>
    </div>
  );
}

function InstallSkill() {
  const preview = usePreviewSkill();
  const install = useInstallSkill();
  const [content, setContent] = useState("");
  const [reviewed, setReviewed] = useState<PreviewSkillResponse | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [required, setRequired] = useState(false);
  const [typed, setTyped] = useState("");
  const [done, setDone] = useState<string | null>(null);

  const isUpdate = reviewed?.change === "update";
  const confirmed = !isUpdate || typed.trim().toLowerCase() === reviewed?.digest.slice(0, CONFIRM_DIGEST_CHARS);

  function review(e: React.FormEvent) {
    e.preventDefault();
    setDone(null);
    setReviewed(null);
    setTyped("");
    install.reset();
    preview.mutate(content, { onSuccess: setReviewed });
  }

  function doInstall() {
    if (!reviewed) return;
    install.mutate(
      { content, ifDigest: reviewed.digest, expectedDigest: reviewed.current_digest, enabled, required },
      {
        onSuccess: (res) => {
          setDone(`${res.change === "unchanged" ? "Already installed" : "Installed"}: ${res.name} v${res.version}.`);
          setContent("");
          setReviewed(null);
          setTyped("");
          setEnabled(false);
          setRequired(false);
        },
      },
    );
  }

  return (
    <Card className="max-w-2xl">
      <h2 className="mb-3 font-display text-sm text-text">Install a skill</h2>
      <form onSubmit={review} className="space-y-3" noValidate>
        <FormField
          as="textarea"
          label="SKILL.md"
          value={content}
          placeholder={"---\nname: my-skill\ndescription: What it is for.\nversion: 1.0.0\n---\nThe procedure, in markdown."}
          help="Frontmatter with name, description and version, then the procedure. At most 20 KB of body."
          onChange={(e) => {
            setContent(e.target.value);
            setReviewed(null);
          }}
        />
        {preview.isError && <ErrorNote message={(preview.error as Error).message} />}
        <FormActions submitLabel="Review" isPending={preview.isPending} disabled={content.trim() === ""} />
      </form>

      {reviewed && (
        <div className="mt-4 space-y-3 border-t border-border-subtle/40 pt-4">
          <div className="space-y-1 text-xs text-text-2">
            <div>
              <span className="font-medium text-text">{reviewed.name}</span> v{reviewed.version}{" "}
              <Tag tone={reviewed.change === "new" ? "good" : "warn"}>{reviewed.change}</Tag>
            </div>
            <p className="break-words">{reviewed.description}</p>
            <div className="break-all font-mono text-[11px] text-text-3">sha256 {reviewed.digest}</div>
            <Detail label="applies to check ids" items={reviewed.applies_to.check_ids} />
            <Detail label="applies to asset types" items={reviewed.applies_to.asset_types} />
            <Detail label="applies to relations" items={reviewed.applies_to.relations} />
            <Detail label="needs tools" items={reviewed.requires_tools} />
          </div>
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded border border-border-subtle bg-surface p-3 font-mono text-[12px] text-text-2">
            {reviewed.body}
          </pre>

          {reviewed.change === "unchanged" && <p className="text-xs text-text-3">This is already installed; nothing to do.</p>}
          {reviewed.change === "new" && (
            <div className="flex flex-wrap gap-4 text-xs text-text-2">
              <label className="flex items-center gap-1.5">
                <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enable now
              </label>
              <label className="flex items-center gap-1.5">
                <input type="checkbox" checked={required} onChange={(e) => setRequired(e.target.checked)} /> Mark required
              </label>
            </div>
          )}
          {isUpdate && (
            <FormField
              label={`Confirm the new digest: type its first ${CONFIRM_DIGEST_CHARS} characters`}
              type="text"
              value={typed}
              placeholder={reviewed.digest.slice(0, CONFIRM_DIGEST_CHARS)}
              help={`This replaces revision ${reviewed.current_digest.slice(0, 12)} for agents once it is enabled. The old revision is kept.`}
              onChange={(e) => setTyped(e.target.value)}
            />
          )}
          {install.isError && <ErrorNote message={(install.error as Error).message} />}
          {reviewed.change !== "unchanged" && (
            <FormActions
              submitLabel={isUpdate ? "Install update" : "Install"}
              type="button"
              onSubmit={doInstall}
              isPending={install.isPending}
              disabled={!confirmed}
              disabledReason={confirmed ? undefined : "Type the digest prefix to confirm."}
            />
          )}
        </div>
      )}
      {done && <SuccessNote message={done} />}
    </Card>
  );
}

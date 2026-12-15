import { useRef, useState } from "react";
import type { NoteImportResult } from "../lib/api";
import { useExportClaims, useImportClaims } from "../lib/queries";
import { ErrorNote } from "../components/ui";

// Export saves every declared claim as one YAML file. Import reads such a file and
// queues each claim in it for review under "Proposed by agents": nothing is declared
// by an import, and you cannot accept the claims you imported, so another admin
// reviews them one by one.
export function KnowledgeTransfer() {
  const exportClaims = useExportClaims();
  const importClaims = useImportClaims();
  const fileInput = useRef<HTMLInputElement>(null);
  const [result, setResult] = useState<NoteImportResult | null>(null);
  const [readError, setReadError] = useState<string | null>(null);

  const download = () => {
    exportClaims.mutate(undefined, {
      onSuccess: (yaml) => {
        const url = URL.createObjectURL(new Blob([yaml], { type: "application/yaml" }));
        const a = document.createElement("a");
        a.href = url;
        a.download = "vulngraph-knowledge.yaml";
        a.click();
        URL.revokeObjectURL(url);
      },
    });
  };

  const upload = async (file: File | undefined) => {
    setResult(null);
    setReadError(null);
    if (!file) return;
    try {
      importClaims.mutate(await file.text(), { onSuccess: setResult });
    } catch {
      setReadError("The file could not be read.");
    }
    if (fileInput.current) fileInput.current.value = "";
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <button
          onClick={download}
          disabled={exportClaims.isPending}
          className="rounded border border-border-subtle px-2 py-1 text-text-2 hover:border-teal/50 hover:text-teal disabled:opacity-50"
        >
          Export YAML
        </button>
        <button
          onClick={() => fileInput.current?.click()}
          disabled={importClaims.isPending}
          className="rounded border border-border-subtle px-2 py-1 text-text-2 hover:border-teal/50 hover:text-teal disabled:opacity-50"
        >
          {importClaims.isPending ? "Importing…" : "Import YAML"}
        </button>
        <input
          ref={fileInput}
          type="file"
          accept=".yaml,.yml,application/yaml"
          className="hidden"
          aria-label="Claims YAML file"
          onChange={(e) => void upload(e.target.files?.[0])}
        />
        <span className="text-[11px] text-text-3">
          An import queues each claim for review; it declares nothing, and you cannot accept your own import.
        </span>
      </div>
      {exportClaims.isError && <ErrorNote message={`Could not export: ${(exportClaims.error as Error).message}`} />}
      {importClaims.isError && <ErrorNote message={`Could not import: ${(importClaims.error as Error).message}`} />}
      {readError && <ErrorNote message={readError} />}
      {result && (
        <div className="text-xs text-text-2" role="status">
          <p>
            {result.created} claim{result.created === 1 ? "" : "s"} queued for review
            {result.skipped.length > 0 && `, ${result.skipped.length} left out`}.
          </p>
          {result.skipped.length > 0 && (
            <ul className="mt-1 space-y-0.5 text-[11px] text-text-3">
              {result.skipped.map((s, i) => (
                <li key={i} className="break-words">
                  {s.subject_kind} {s.subject_id} · {s.relation}: {s.reason}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}

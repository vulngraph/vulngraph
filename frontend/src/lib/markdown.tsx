import { useEffect, useRef, useState } from "react";
import { ExternalLink, Play } from "lucide-react";
import { copyText } from "./clipboard";
import { router } from "../router";

function CodeCopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const mountedRef = useRef(true);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    mountedRef.current = false;
    if (timerRef.current !== null) clearTimeout(timerRef.current);
  }, []);
  return <button type="button" aria-label="Copy code" onClick={() => {
    void copyText(text).then((ok) => {
      if (!ok || !mountedRef.current) return;
      setCopied(true);
      if (timerRef.current !== null) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(() => {
        timerRef.current = null;
        if (mountedRef.current) setCopied(false);
      }, 1500);
    });
  }} style={{ padding: "2px 7px", borderRadius: 4, border: "1px solid var(--graph-border)", background: "transparent", color: "var(--graph-text-2)", fontSize: 11, cursor: "pointer" }}>{copied ? "Copied ✓" : "Copy"}</button>;
}

// Split only on unescaped pipes outside inline code; preserve literal edge pipes.
function tableCells(row: string): string[] {
  const text = row.trim();
  const cells: string[] = [];
  let cell = "";
  let inCode = false;
  let lastDelimiter = false;
  for (let i = text.startsWith("|") ? 1 : 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\" && text[i + 1] === "\\") { cell += "\\\\"; i++; lastDelimiter = false; continue; }
    if (ch === "\\" && text[i + 1] === "|") { cell += "|"; i++; lastDelimiter = false; continue; }
    if (ch === "`" && (inCode || text.indexOf("`", i + 1) !== -1)) inCode = !inCode;
    if (ch === "|" && !inCode) { cells.push(cell.trim()); cell = ""; lastDelimiter = true; }
    else { cell += ch; lastDelimiter = false; }
  }
  if (!lastDelimiter) cells.push(cell.trim());
  return cells;
}

// ── Markdown renderer ─────────────────────────────────────────────────────────
// Lightweight: code fences, inline code, bold, italic, bullet lists, line breaks.
// Shared by ChatPanel and DecisionDetailPanel so both AI-chat surfaces render
// the same way instead of one showing raw Markdown syntax.

export function renderMarkdown(text: string, options?: { allowRunCypher?: boolean }): React.ReactNode[] {
  const lines = text.split("\n");
  const out: React.ReactNode[] = [];
  let i = 0;
  let key = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.startsWith("```")) {
      const lang = line.slice(3).trim().toLowerCase();
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      const codeText = codeLines.join("\n");
      const isCypher = lang === "cypher";
      out.push(
        <div key={key++} style={{ position: "relative", margin: "6px 0" }}>
          <div style={{
            display: "flex", alignItems: "center", justifyContent: "space-between",
            padding: "4px 10px 2px",
            background: isCypher ? "var(--graph-teal-tint)" : "var(--graph-code-head-bg)",
            borderRadius: "6px 6px 0 0",
            border: `1px solid ${isCypher ? "var(--graph-teal-line)" : "var(--graph-code-border)"}`,
            borderBottom: "none",
          }}>
            <span style={{
              fontSize: "11px", fontFamily: "monospace",
              color: isCypher ? "var(--graph-teal)" : "var(--graph-text-3)",
              textTransform: "uppercase", letterSpacing: "0.08em",
            }}>{lang || "code"}</span>
            <div style={{ display: "flex", gap: 6 }}>
            <CodeCopyButton text={codeText} />
            {isCypher && options?.allowRunCypher !== false && (
              <button
                onClick={() => {
                  window.dispatchEvent(new CustomEvent("graph:run-cypher", { detail: { cypher: codeText } }));
                  void router.navigate({ to: "/investigate/graph" });
                }}
                title="Run this query in the Graph Explorer"
                style={{
                  display: "flex", alignItems: "center", gap: "4px",
                  padding: "2px 7px", borderRadius: "4px",
                  border: "1px solid var(--graph-teal-line)",
                  background: "var(--graph-teal-tint)", color: "var(--graph-teal)",
                  fontSize: "11px", fontWeight: 600, cursor: "pointer",
                  transition: "all 0.15s",
                }}
                onMouseEnter={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "var(--graph-surface-4)"; }}
                onMouseLeave={(e) => { (e.currentTarget as HTMLButtonElement).style.background = "var(--graph-teal-tint)"; }}
              >
                <Play style={{ width: "9px", height: "9px", fill: "var(--graph-teal)" }} />
                Run in graph
                <ExternalLink style={{ width: "9px", height: "9px" }} />
              </button>
            )}
            </div>
          </div>
          <pre style={{
            margin: 0, padding: "8px 10px",
            background: "var(--graph-code-bg)",
            border: "1px solid var(--graph-code-border)",
            borderRadius: "0 0 6px 6px",
            fontSize: "11px", lineHeight: 1.55, overflowX: "auto",
            color: "var(--graph-text-2)", fontFamily: "monospace",
          }}>
            <code>{codeText}</code>
          </pre>
        </div>
      );
      i++; // skip closing ```
      continue;
    }

    // GFM tables require a separator row; plain text remains plain text.
    if (line.includes("|") && i + 1 < lines.length && /^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(lines[i + 1])) {
      const headers = tableCells(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) rows.push(tableCells(lines[i++]));
      out.push(<div key={key++} className="overflow-x-auto rounded border" style={{ borderColor: "var(--graph-border)", background: "var(--graph-panel-bg)", margin: "6px 0" }}><table style={{ borderCollapse: "collapse", width: "100%", fontSize: 12 }}><thead><tr>{headers.map((cell, n) => <th key={n} style={{ textAlign: "left", padding: "6px 8px", borderBottom: "1px solid var(--graph-border)" }}>{inlineFormat(cell)}</th>)}</tr></thead><tbody>{rows.map((row, n) => <tr key={n}>{headers.map((_, col) => <td key={col} style={{ padding: "6px 8px", borderBottom: "1px solid var(--graph-border)" }}>{inlineFormat(row[col] ?? "")}</td>)}</tr>)}</tbody></table></div>);
      continue;
    }
    if (/^\s{0,3}(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      out.push(<hr key={key++} style={{ border: 0, borderTop: "1px solid var(--graph-border)", margin: "8px 0" }} />); i++; continue;
    }
    if (/^\s*>/.test(line)) {
      const quote: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) quote.push(lines[i++].replace(/^\s*>\s?/, ""));
      out.push(<blockquote key={key++} style={{ borderLeft: "2px solid var(--graph-teal)", margin: "6px 0", paddingLeft: 10, color: "var(--graph-text-3)" }}>{quote.map((part, n) => <div key={n}>{inlineFormat(part)}</div>)}</blockquote>); continue;
    }

    // Bullet list item
    if (line.match(/^[-*•]\s/)) {
      const items: string[] = [];
      while (i < lines.length && lines[i].match(/^[-*•]\s/)) {
        items.push(lines[i].replace(/^[-*•]\s/, ""));
        i++;
      }
      out.push(
        <ul key={key++} style={{ margin: "4px 0 4px 16px", padding: 0, listStyle: "disc" }}>
          {items.map((item, idx) => (
            <li key={idx} style={{ fontSize: "13px", color: "var(--graph-text-2)", lineHeight: 1.6, marginBottom: "2px" }}>
              {inlineFormat(item)}
            </li>
          ))}
        </ul>
      );
      continue;
    }

    // Numbered list
    if (line.match(/^\d+\.\s/)) {
      const items: string[] = [];
      while (i < lines.length && lines[i].match(/^\d+\.\s/)) {
        items.push(lines[i].replace(/^\d+\.\s/, ""));
        i++;
      }
      out.push(
        <ol key={key++} style={{ margin: "4px 0 4px 20px", padding: 0 }}>
          {items.map((item, idx) => (
            <li key={idx} style={{ fontSize: "13px", color: "var(--graph-text-2)", lineHeight: 1.6, marginBottom: "2px" }}>
              {inlineFormat(item)}
            </li>
          ))}
        </ol>
      );
      continue;
    }

    // Empty line → spacing
    if (line.trim() === "") {
      out.push(<div key={key++} style={{ height: "6px" }} />);
      i++;
      continue;
    }

    // Heading (##)
    const headingMatch = line.match(/^(#{1,4})\s+(.*)/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      out.push(
        <div role="heading" aria-level={level} key={key++} style={{
          fontSize: level === 1 ? "14px" : level === 2 ? "13px" : "12.5px",
          fontWeight: 600, color: "var(--graph-text)",
          marginTop: "10px", marginBottom: "3px",
          fontFamily: "var(--font-display)",
        }}>
          {inlineFormat(headingMatch[2])}
        </div>
      );
      i++;
      continue;
    }

    // Normal paragraph line
    out.push(
      <div key={key++} style={{ fontSize: "13px", lineHeight: 1.65, color: "var(--graph-text-2)" }}>
        {inlineFormat(line)}
      </div>
    );
    i++;
  }

  return out;
}

export function inlineFormat(text: string): React.ReactNode {
  // Split on **bold**, *italic*, `code`
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g);
  return parts.map((part, i) => {
    if (part.startsWith("**") && part.endsWith("**"))
      return <strong key={i} style={{ color: "var(--graph-text)", fontWeight: 600 }}>{part.slice(2, -2)}</strong>;
    if (part.startsWith("*") && part.endsWith("*"))
      return <em key={i}>{part.slice(1, -1)}</em>;
    if (part.startsWith("`") && part.endsWith("`"))
      return <code key={i} style={{
        background: "var(--graph-code-bg)", border: "1px solid var(--graph-code-border)",
        borderRadius: "3px", padding: "1px 4px",
        fontFamily: "monospace", fontSize: "11px", color: "var(--graph-teal)",
      }}>{part.slice(1, -1)}</code>;
    return part;
  });
}

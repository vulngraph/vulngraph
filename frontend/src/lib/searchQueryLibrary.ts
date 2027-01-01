import { CYPHER_EXAMPLES } from "./queryLibrary";

// Match all words across the label, category, description, id and Cypher.
export function searchQueryLibrary(term: string) {
  const words = term.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return CYPHER_EXAMPLES.filter((q) => {
    const text = [q.id, q.label, q.category, q.desc, q.cypher].join(" ").toLowerCase();
    return words.every((word) => text.includes(word));
  });
}

package graphschema

// LegacyMentionCond drops a graph_edges row that records only that a file
// names an identity, written as a defined_in before mentions became
// mentioned_in. Sync no longer re-stamps those rows, but they stay fresh for
// EdgeFreshnessCond's window, so every defined_in reader that could load,
// walk or name an owner from them applies this beside the freshness gate.
const LegacyMentionCond = "NOT (edge_type = 'defined_in' AND JSONExtractString(properties, 'match') = 'identifier_mention')"

package explore

// Graph values a Cypher result row can carry in Result.Rows: a node, a
// relationship or a path returned whole (inside collect(), a list or a map, or
// as a scalar column), whichever engine produced them.
//
// The field names, their order and the missing JSON tags are deliberate. They
// match the values the graph engine binding produced before these types existed, so
// the rows encode to the same JSON over the worker RPC and print the same with
// fmt. Saved-query detection keys and API clients depend on both.

// ElementID is an engine's internal identity for a node or relationship. It is
// stable only within one result: a rebuild renumbers it. Use it to join a
// relationship to its endpoint nodes in the same result, never as a key.
type ElementID struct {
	TableID uint64
	Offset  uint64
}

// NodeValue is a node returned whole.
type NodeValue struct {
	ID         ElementID
	Label      string
	Properties map[string]any
}

// RelValue is a relationship returned whole. SourceID and DestinationID name
// its endpoints by ElementID.
type RelValue struct {
	ID            ElementID
	SourceID      ElementID
	DestinationID ElementID
	Label         string
	Properties    map[string]any
}

// PathValue is a path returned whole: its nodes in walk order and the
// relationships between them.
type PathValue struct {
	Nodes         []NodeValue
	Relationships []RelValue
}

// MapEntry is one entry of a Cypher MAP value. A MAP is returned as a slice of
// entries because its keys need not be strings.
type MapEntry struct {
	Key   any
	Value any
}

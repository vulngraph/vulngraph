package mcp

// toolAnnotations are the MCP tool annotations (spec 2025-03-26 and later).
// Every field is always sent: a client that treats a tool without hints as a
// read would otherwise take an admin write for one. The spec's defaults are
// the cautious ones (not read-only, destructive, open world), so an omitted
// false would read as the opposite of what is meant.
type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

// The annotation classes. A tool declares exactly one of them
// (TestEveryMCPToolDeclaresAnnotations).
var (
	// annRead reads Vulngraph's own stores and changes nothing.
	annRead = toolAnnotations{ReadOnlyHint: true, IdempotentHint: true}
	// annLiveRead reads a cloud provider's API live and changes nothing.
	annLiveRead = toolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true}
	// annWrite only adds a new record to Vulngraph's state (a note, a
	// proposal, a review request) and changes nothing that already exists.
	annWrite = toolAnnotations{}
	// annDestructiveWrite updates, ends or replaces state that already exists
	// in Vulngraph (a suppression, a withdrawn or revised proposal, a claimed,
	// completed or released work item, a replaced inventory).
	annDestructiveWrite = toolAnnotations{DestructiveHint: true}
	// annExternalWrite adds to Vulngraph's state from a call outside it (a
	// queued cloud reread, a linked pull request read from GitHub).
	annExternalWrite = toolAnnotations{OpenWorldHint: true}
	// annCloudChange changes a cloud account, after a person's approval.
	annCloudChange = toolAnnotations{DestructiveHint: true, OpenWorldHint: true}
)

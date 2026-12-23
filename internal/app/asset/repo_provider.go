package asset

// providerCond is the inventory read's provider predicate and its bind
// arguments: none for "" (any provider), the literal empty provider for
// ProviderUnattributed, and a bound value otherwise.
func providerCond(provider string) (string, []any) {
	switch provider {
	case "":
		return "", nil
	case ProviderUnattributed:
		return "provider = ''", nil
	default:
		return "provider = ?", []any{provider}
	}
}

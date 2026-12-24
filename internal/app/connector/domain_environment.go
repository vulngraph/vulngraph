package connector

import (
	"errors"
	"fmt"
	"maps"
	"regexp"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// AuditActionEnvironmentChange is written for every environment declaration
// change. Details: before, after (each {environment, accounts}).
const AuditActionEnvironmentChange = "connector.environment_change"

// MaxDeclaredAccounts bounds a declaration's account entries: an organization
// larger than this declares by connector (one per account under aws_org).
const MaxDeclaredAccounts = 1000

// declaredAccountRE is an account key: an AWS account id, a GCP project id, an
// Azure subscription id, or any provider's account identifier of that shape.
var declaredAccountRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ErrInvalidEnvironment is a declaration naming something other than prod,
// staging or dev, or an account key that is not an account identifier.
var ErrInvalidEnvironment = errors.New("connector: invalid environment declaration")

// EnvironmentDeclaration is the operator's statement of which environment a
// connector's assets belong to: Default for the whole connector, Accounts per
// account id (an entry wins over Default for that account). The zero value
// declares nothing. A declaration is evidence the operator gave, never a guess:
// the sync stamps it on each asset, and a resource's own environment tag or
// namespace still wins (asset.ClassifyEnvironment).
type EnvironmentDeclaration struct {
	Default  asset.Environment
	Accounts map[string]asset.Environment
}

// Empty reports whether the declaration declares nothing.
func (d EnvironmentDeclaration) Empty() bool {
	return d.Default == "" && len(d.Accounts) == 0
}

// Validate refuses any value but prod, staging or dev ("" is allowed for
// Default: no connector-wide declaration), and account keys that are not
// account identifiers.
func (d EnvironmentDeclaration) Validate() error {
	if d.Default != "" {
		if _, ok := asset.ParseDeclaredEnvironment(string(d.Default)); !ok {
			return fmt.Errorf("%w: environment %q is not prod, staging or dev", ErrInvalidEnvironment, d.Default)
		}
	}
	if len(d.Accounts) > MaxDeclaredAccounts {
		return fmt.Errorf("%w: %d accounts exceed the limit of %d", ErrInvalidEnvironment, len(d.Accounts), MaxDeclaredAccounts)
	}
	for acct, env := range d.Accounts {
		if !declaredAccountRE.MatchString(acct) {
			return fmt.Errorf("%w: account %q is not an account identifier", ErrInvalidEnvironment, acct)
		}
		if _, ok := asset.ParseDeclaredEnvironment(string(env)); !ok {
			return fmt.Errorf("%w: account %s: environment %q is not prod, staging or dev", ErrInvalidEnvironment, acct, env)
		}
	}
	return nil
}

// For is the declared environment of an asset in account, and which entry
// declared it (asset.EnvSourceConnectorAccount or asset.EnvSourceConnector).
// ok is false when nothing is declared for it.
func (d EnvironmentDeclaration) For(account string) (env asset.Environment, source string, ok bool) {
	if e, found := d.Accounts[account]; found && account != "" {
		return e, asset.EnvSourceConnectorAccount, true
	}
	if d.Default != "" {
		return d.Default, asset.EnvSourceConnector, true
	}
	return "", "", false
}

// Clone is a copy that shares no map with d.
func (d EnvironmentDeclaration) Clone() EnvironmentDeclaration {
	return EnvironmentDeclaration{Default: d.Default, Accounts: maps.Clone(d.Accounts)}
}

// DeclaredEnvironment is the environment the operator declared for an asset of
// c in account: c's own declaration first, then, for an aws_org child, its
// organization connector's (Get supplies it as InheritedEnvironment).
func (c Connector) DeclaredEnvironment(account string) (asset.Environment, string, bool) {
	if env, source, ok := c.Environment.For(account); ok {
		return env, source, true
	}
	return c.InheritedEnvironment.For(account)
}

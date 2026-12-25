package asset

// MetaReadScope says which of a sweep's scopes read an AWS asset:
// ReadScopeRegion for its region's scope, ReadScopeGlobal for the global
// services scope (IAM, Route53, S3 and the like), which lists a resource
// whatever region it sits in. The collector stamps it on every asset it
// returns; a row written before the stamp existed has none. It describes the
// sweep, not the resource, so it is never written to the change log.
//
// What reads it: a region a connector's sync leaves out (excluded by an
// admin, or unreachable) is unread only for what its region's scope reads. A
// globally listed bucket there is still read every sweep, so a row of one the
// sweep no longer returns is gone, not unread.
const MetaReadScope = "prov_read_scope"

// The MetaReadScope values.
const (
	ReadScopeRegion = "region"
	ReadScopeGlobal = "global"
)

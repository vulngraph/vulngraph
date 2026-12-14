# Azure Container Registry: listing and pulling images

Vulngraph lists the container registries of a subscription with the Azure connector
(`Microsoft.ContainerRegistry/registries/read`, covered by the `Reader` role), records each
registry's admin-user, anonymous-pull and public-network settings, and scans the newest images
it can read (10 tags per repository, 100 repositories per registry, 500 images per
subscription).

Reading the images and pulling them are data-plane calls and need their own role on each
registry, which `Reader` does not include:

- `AcrPull` on the registry (or a repository scope). If the registry uses
  attribute-based access control (ABAC), also assign `Container Registry Repository Catalog Lister`
  and `Container Registry Repository Reader`, which split the catalog, tag and pull permissions.

The connector must carry `tenant_id` (a service principal always does): the registry's token
exchange needs it. The exchange uses the connector's own credential and mints a registry refresh
token valid for about three hours, held in memory and never stored.

What the registry asset says when something is missing (`images_listed`):

| value | meaning |
| --- | --- |
| `complete` | every repository within the bounds was read |
| `partial` | a bound was reached, or a repository could not be read |
| `unreadable` | the catalog could not be read (usually the missing role above) |
| `unreachable` | public network access is disabled, so the worker cannot connect |

None of these is ever "no images". A private-network registry needs the worker to reach it
privately; Vulngraph does not open a path to it.

Which Azure connector's credential pulls an image is not recorded: a registry host does not name
its subscription, so each enabled Azure connector is tried in order and the first token exchange
that succeeds is used. If that identity lacks `AcrPull` the scan reports the registry's refusal.

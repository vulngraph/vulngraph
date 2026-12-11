// vulngraph-corpus-static: not generated. The worked catalogue questions of branch
// more-graph-questions (its internal/graphschema/examples.json), copied as they stand;
// TestCorpusIsFresh leaves this file alone. When that branch lands they reach
// examples.cypher and this file goes.

// vulngraph-corpus: repos-federating-into-public-roles
MATCH (repo:Repo)-[f:FederatedAccess]->(r:IamRole)
WHERE r.trust_entry = 'public'
RETURN repo, f, r
LIMIT 50

// vulngraph-corpus: exposed-running-as-escalating-identity
MATCH (a:Asset {exposed: 1})-[r:ExecutesAs|HasRole]->(role:IamRole)
WHERE role.privesc_count > 0
RETURN a, r, role
ORDER BY role.privesc_count DESC, a.score DESC
LIMIT 50

// vulngraph-corpus: reachable-pods-kev-images
MATCH (w:K8sWorkload)-[ri:RunsImage]->(img:Asset)
WHERE img.has_kev = 1 AND w.internet_hops >= 0 AND w.internet_hops <= 3
RETURN w, ri, img
ORDER BY w.internet_hops, img.score DESC
LIMIT 50

// vulngraph-corpus: reachable-services-kev-images
MATCH (svc:Asset)-[ri:RunsImageAsset]->(img:Asset)
WHERE img.has_kev = 1 AND svc.internet_hops >= 0 AND svc.internet_hops <= 3
RETURN svc, ri, img
ORDER BY svc.internet_hops, img.score DESC
LIMIT 50

// vulngraph-corpus: k8s-pods-cluster-admin
MATCH (p:K8sWorkload)-[x:ExecutesAsK8sServiceAccount]->(sa:K8sWorkload)
      -[b1:BindsK8sWorkload]->(b:Asset)-[b2:Binds]->(cr:Asset)
WHERE b.type = 'k8s_cluster_role_binding' AND cr.type = 'k8s_cluster_role' AND cr.name = 'cluster-admin'
RETURN p, x, sa, b1, b, b2, cr
LIMIT 50

// vulngraph-corpus: k8s-reachable-pods-cluster-admin
MATCH (p:K8sWorkload)-[x:ExecutesAsK8sServiceAccount]->(sa:K8sWorkload)
      -[b1:BindsK8sWorkload]->(b:Asset)-[b2:Binds]->(cr:Asset)
WHERE b.type = 'k8s_cluster_role_binding' AND cr.type = 'k8s_cluster_role' AND cr.name = 'cluster-admin'
  AND p.internet_hops >= 0 AND p.internet_hops <= 3
RETURN p, x, sa, b1, b, b2, cr
ORDER BY p.internet_hops
LIMIT 50

// vulngraph-corpus: k8s-reachable-pods-cloud-role
MATCH (p:K8sWorkload)-[x:ExecutesAsK8sServiceAccount]->(sa:K8sWorkload)
      -[e:ExecutesAsK8sWorkload|FederatedAccessK8sWorkload]->(r:IamRole)
WHERE p.internet_hops >= 0 AND p.internet_hops <= 3
RETURN p, x, sa, r, collect(DISTINCT label(e)) AS via
ORDER BY r.score DESC
LIMIT 50

// vulngraph-corpus: public-stores-sensitive-data
MATCH (s:Asset)-[c:ContainsData]->(d:DataClass)
WHERE s.public_tier IN [1, 2] AND d.classification <> 'internal'
RETURN s, c, d
ORDER BY s.public_tier DESC, s.score DESC
LIMIT 50

// vulngraph-corpus: unencrypted-stores-sensitive-data
MATCH (s:Asset)-[c:ContainsData]->(d:DataClass)
WHERE s.encrypted = 0 AND d.classification <> 'internal'
RETURN s, c, d
ORDER BY s.score DESC
LIMIT 50

// vulngraph-corpus: public-unencrypted-stores
MATCH (s:Asset)
WHERE s.public_tier IN [1, 2] AND s.encrypted = 0
RETURN s
ORDER BY s.public_tier DESC, s.score DESC
LIMIT 50

// vulngraph-corpus: store-exposure-unknown
MATCH (s:Asset)-[c:ContainsData]->(d:DataClass)
WHERE s.public_tier = 3 AND d.classification <> 'internal'
RETURN s, c, d
ORDER BY s.score DESC
LIMIT 50

// vulngraph-corpus: people-who-can-read-secrets
MATCH (h:Asset)-[f:FederatedAccessAsset]->(r:IamRole)-[s:AccessesSecret]->(sec:Asset)
WHERE h.type = 'human_identity'
RETURN h, f, r, s, sec
LIMIT 50

// vulngraph-corpus: roles-anyone-can-assume
MATCH (r:IamRole)
WHERE r.trust_entry = 'public'
RETURN r
ORDER BY r.score DESC
LIMIT 50

// vulngraph-corpus: public-trust-roles-that-escalate
MATCH (r:IamRole)
WHERE r.trust_entry = 'public' AND r.privesc_count > 0
RETURN r
ORDER BY r.privesc_count DESC, r.score DESC
LIMIT 50

// vulngraph-corpus: identities-most-escalation-findings
MATCH (r:IamRole)
WHERE r.privesc_count > 0
RETURN r
ORDER BY r.privesc_count DESC, r.score DESC
LIMIT 30

// vulngraph-corpus: people-federating-into-escalating-roles
MATCH (h:Asset)-[f:FederatedAccessAsset]->(r:IamRole)-[e:CanEscalateTo]->(t:IamRole)
WHERE h.type = 'human_identity'
RETURN h, f, r, e, t
LIMIT 50

// vulngraph-corpus: second-ring-reachable
MATCH (a:Asset)
WHERE a.internet_hops >= 1 AND a.internet_hops <= 3 AND a.type <> 'security_group'
RETURN a
ORDER BY a.internet_hops, a.score DESC
LIMIT 50

// vulngraph-corpus: second-ring-identities
MATCH (r:IamRole)
WHERE r.internet_hops >= 1 AND r.internet_hops <= 3
RETURN r
ORDER BY r.internet_hops, r.score DESC
LIMIT 50

// vulngraph-corpus: second-ring-k8s-workloads
MATCH (w:K8sWorkload)
WHERE w.internet_hops >= 1 AND w.internet_hops <= 3
RETURN w
ORDER BY w.internet_hops, w.score DESC
LIMIT 50

// vulngraph-corpus: exposure-not-measured
MATCH (a:Asset) WHERE a.internet_hops = -2
RETURN 'Asset' AS label, a.type AS type, count(*) AS n
UNION ALL
MATCH (r:IamRole) WHERE r.internet_hops = -2
RETURN 'IamRole' AS label, r.type AS type, count(*) AS n
UNION ALL
MATCH (w:K8sWorkload) WHERE w.internet_hops = -2
RETURN 'K8sWorkload' AS label, w.type AS type, count(*) AS n

// vulngraph-corpus: sso-people-admin-reach
MATCH (h:Asset)-[:MemberOf]->(:`Group`)-[:MemberOfGroup]->(:`Group`)
      -[:AssignedTo]->(:PermissionSet)-[:GrantsAdmin]->(acct:CloudAccount)
RETURN h.name AS person, count(DISTINCT acct.id) AS admin_accounts, collect(DISTINCT acct.name) AS accounts
ORDER BY admin_accounts DESC, person
LIMIT 100

// vulngraph-corpus: sso-admin-reach-per-account
MATCH (h:Asset)-[:MemberOf]->(:`Group`)-[:MemberOfGroup]->(:`Group`)
      -[:AssignedTo]->(:PermissionSet)-[:GrantsAdmin]->(acct:CloudAccount)
RETURN acct.id AS account_id, acct.name AS account, count(DISTINCT h.id) AS admins
ORDER BY admins DESC, account_id
LIMIT 50

// vulngraph-corpus: sso-okta-users-cloud-admin
MATCH (h:Asset)-[m:MemberOf]->(og:`Group`)-[mg:MemberOfGroup]->(g:`Group`)
      -[a:AssignedTo]->(ps:PermissionSet)-[ga:GrantsAdmin]->(acct:CloudAccount)
RETURN h, m, og, mg, g, a, ps, ga, acct
LIMIT 100

// vulngraph-corpus: exposed-assets-no-declaring-repo
MATCH (a:Asset {exposed: 1})
WHERE a.type IN ['api_gateway', 'azure_function', 'azure_sql_database', 'azure_sql_server', 'azure_storage_account',
    'azure_webapp', 'cloud_function', 'cloudrun_service', 'cloudsql_instance', 'container_image', 'dynamodb_table',
    'ecs_service', 'elasticache_cluster', 'gce_instance', 'gcp_forwarding_rule', 'k8s_service', 'lambda_function',
    'load_balancer', 'rds_instance', 's3_bucket', 'secretsmanager_secret', 'ssm_parameter']
  AND NOT (a)-[:DefinedInAsset]->(:Repo)
RETURN a
ORDER BY a.score DESC
LIMIT 50

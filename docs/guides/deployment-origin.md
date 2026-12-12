# Which repository ships the exposed service?

A package alert gives you a library name. To find the team that can ship a fix, start with a running service and follow its deployment relationship back to source. The bundled Acme environment gives you two services with the same package and different exposure.

1. Follow [Install and run](../getting-started.md#1-run-it-locally). In **Settings → Connectors**, add the demo connector and choose **Sync now**. Wait for the worker to publish the graph.
2. Open **Graph** and run the query below. It joins each internet-facing service to the repository that deploys it and the image it runs. Package inventory is not in Cypher, so select the image and choose **Expand**: its packages are read from ClickHouse on demand, and `litellm` appears.

```cypher
MATCH (repo:Repo)-[d:DeploysToService]->(w:Asset)-[x:ExposedToInternet]->(i:Asset {id: 'internet'})
MATCH (w)-[ri:RunsImage|RunsImageAsset]->(img:Asset)
RETURN repo, d, w, x, i, ri, img
```

Follow the result to **acme-corp/ai-gateway**. The second service, **support-bot**, runs the same library but has no path from the internet, so it does not appear. To list every service that runs a package, seed the structured query API with the package instead ([where is this package running?](../examples.md#where-is-this-package-running)).

![Acme demo: acme-corp/ai-gateway deploys the internet-facing ai-gateway service; expanding its image adds litellm](../images/supply-chain-dark.png)

## Decide what the path proves

The image-to-package edge tells you what inventory found. The exposure edge describes collected configuration. To determine whether a CVE applies, check the installed version and affected range. To attribute an exact release, confirm the build digest and deployment record in your release system.

On your estate, connect GitHub and the cloud or cluster that runs the workload. Inspect the deployment relationship and its evidence. A Kubernetes manifest match, an IAM trust relationship and a Terraform state match answer different ownership questions. A missing path can mean a source was outside collection scope. [Deployment and ownership queries](../queries.md) · [Connector permissions](../connecting.md)

Next, check which automation can access the repository that ships the service. [Investigate GitHub Apps and Actions](github-access.md)

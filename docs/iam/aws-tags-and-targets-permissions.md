# AWS resource tags and load balancer targets

These reads give assets their owner and environment tags, and tell the graph
what each load balancer forwards to. All are read-only.

| Permission | Read | Feeds |
|---|---|---|
| `tag:GetResources` | one paginated listing per region (`internal/collect/aws/resource_tags.go`), filtered to S3 buckets, RDS instances and clusters, Lambda functions, load balancers and target groups, ECS clusters, services and task definitions, ECR repositories, KMS keys and EKS clusters | asset tags (owner and environment attribution) |
| `iam:GetAccountAuthorizationDetails` | IAM role tags, from the listing the role collector already reads | `iam_role` tags |
| `iam:GetUser` | IAM user tags, from the call the user collector already makes for the permissions boundary | `iam_user` tags |
| `elasticloadbalancing:DescribeTargetHealth` | the targets registered in each target group ([aws-elb-permissions.md](aws-elb-permissions.md)) | `load_balancer -routes_to->` EC2 instance, Lambda function or ALB |
| `lambda:ListAliases`, `lambda:GetPolicy` (with `Qualifier`) | each Lambda alias, and the resource policy of every alias and function URL qualifier | `public_access` of a function whose alias grants public invoke, with or without a URL |

The Tagging API does not cover IAM, so role and user tags come from the IAM
calls. EC2-family resources and Secrets Manager secrets already carry their tags
from their own listings.

The AWS-managed `SecurityAudit` policy that the `GraphReadOnly` role attaches
grants all of them (`tag:GetResources`, `iam:Get*`,
`elasticloadbalancing:Describe*`, `lambda:List*`, `lambda:GetPolicy`), so a deployed connector
needs no change. A hand-written least-privilege policy needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GraphTagsAndTargetsRead",
      "Effect": "Allow",
      "Action": [
        "tag:GetResources",
        "iam:GetAccountAuthorizationDetails",
        "iam:GetUser",
        "elasticloadbalancing:DescribeTargetHealth",
        "lambda:ListAliases",
        "lambda:GetPolicy"
      ],
      "Resource": "*"
    }
  ]
}
```

## Without the permissions

A refused `tag:GetResources` logs a warning and leaves those resources without
tags for the sweep. It is not an inventory gap, so the sweep is not flagged
partial and no asset is retired. A refused `DescribeTargetHealth` leaves that
group's `targets` unread: the balancer gets no edge to those targets this sweep,
and the group is not read as empty.

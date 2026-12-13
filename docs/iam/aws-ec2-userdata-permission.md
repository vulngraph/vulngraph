# AWS EC2 user-data read access (`ec2:DescribeInstanceAttribute`)

The AWS collector reads each running instance's user data once per sweep and
scans it for credentials (`internal/collect/aws/instances_userdata.go`). The
script is not stored: the instance gets `userdata_secrets`, a list of
`rule:fingerprint` pairs. Each pair becomes an `exposed_secret` asset joined to
the instance by a `holds_secret` edge, and the `aws-ec2-userdata-secret` check
reads the same key.

A denied or failed read leaves the key absent, which reads as unknown, never as
clean.

The AWS-managed `SecurityAudit` policy that `GraphReadOnly` attaches already
grants it (`ec2:Describe*`). A hand-written least-privilege policy needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GraphUserDataRead",
      "Effect": "Allow",
      "Action": ["ec2:DescribeInstanceAttribute"],
      "Resource": "*"
    }
  ]
}
```

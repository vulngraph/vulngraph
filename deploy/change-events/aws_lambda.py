"""EventBridge subscriber for a full inventory refresh of one AWS account."""
import os
from relay import forward


def handler(event, context):
    if event["account"] != os.environ["VG_AWS_ACCOUNT"] or event["region"] != os.environ["VG_AWS_REGION"]:
        raise ValueError("unexpected EventBridge account or region")
    forward(event["id"])

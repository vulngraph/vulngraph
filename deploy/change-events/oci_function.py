"""Oracle Functions entry point for an OCI Events bucket-change rule."""
import json
import os

from relay import forward


def handler(ctx, data):
    event = json.load(data)
    if event["source"] != "objectstorage":
        raise ValueError("unexpected OCI event source")
    if event["data"]["compartmentId"] != os.environ["VG_OCI_COMPARTMENT"]:
        raise ValueError("unexpected OCI event compartment")
    if event["eventType"] in (
        "com.oraclecloud.objectstorage.createbucket",
        "com.oraclecloud.objectstorage.updatebucket",
        "com.oraclecloud.objectstorage.deletebucket",
    ):
        forward(event["eventID"])

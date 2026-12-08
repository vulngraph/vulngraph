"""Oracle Functions entry point for compartment-scoped OCI inventory events."""
import json
import os

from relay import forward


OPERATIONS = {
    "objectstorage": {"createbucket", "updatebucket", "deletebucket"},
    "computeapi": {"launchinstance.end", "updateinstance", "instanceaction.end",
                   "terminateinstance.end", "attachvnic.end", "detachvnic.end"},
    "virtualnetwork": {
        *(verb + resource for verb in ("create", "update", "delete")
          for resource in ("internetgateway", "routetable", "securitylist",
                           "networksecuritygroup", "subnet", "privateip", "publicip")),
        "changeinternetgatewaycompartment", "changenetworksecuritygroupcompartment",
        "changepublicipcompartment", "changeroutetablecompartment",
        "changesecuritylistcompartment", "updatevnic",
    },
    "clustersapi": {"createcluster.end", "updatecluster.end", "deletecluster.end"},
}


def handler(ctx, data):
    event = json.load(data)
    source = event["source"].lower()
    if source not in OPERATIONS:
        raise ValueError("unexpected OCI event source")
    if event["data"]["compartmentId"] != os.environ["VG_OCI_COMPARTMENT"]:
        raise ValueError("unexpected OCI event compartment")
    prefix = "com.oraclecloud." + source + "."
    if event["eventType"] not in {prefix + operation for operation in OPERATIONS[source]}:
        return
    # Oracle's published Compute and OKE envelopes use different ID casing.
    delivery = event.get("eventID", event.get("eventId"))
    if not isinstance(delivery, str) or not delivery or event.get("eventId", delivery) != delivery:
        raise ValueError("invalid OCI event ID")
    forward(delivery)

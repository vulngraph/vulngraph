"""Forward one authenticated source notification. Inventory stays at the provider."""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import uuid


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def forward(delivery_id):
    connector = str(uuid.UUID(os.environ["VG_CONNECTOR_ID"]))
    origin = urllib.parse.urlsplit(os.environ["VG_ORIGIN"])
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.path not in ("", "/") or origin.query or origin.fragment):
        raise ValueError("VG_ORIGIN must be an HTTPS origin")
    secret = os.environ["VG_CHANGE_SECRET"].encode()
    if not secret or not isinstance(delivery_id, str) or not 1 <= len(delivery_id.encode()) <= 256:
        raise ValueError("missing secret or invalid delivery ID")
    body = json.dumps({"connector_id": connector, "delivery_id": delivery_id}).encode()
    ts = str(int(time.time()))
    sig = hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        f"https://{origin.netloc}/api/webhooks/connectors/{connector}", data=body,
        headers={"Content-Type": "application/json", "X-Graph-Timestamp": ts,
                 "X-Graph-Signature": "sha256=" + sig},
    )
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as result:
        if result.status != 202:
            raise RuntimeError(f"unexpected refresh response {result.status}")


def pubsub_change(source, message):
    if source != os.environ["VG_PUBSUB_SOURCE"]:
        raise ValueError("unexpected Pub/Sub topic")
    forward(message["messageId"])


def azure_change(event):
    # Event Grid schema, delivered through a dedicated Service Bus queue.
    if event["topic"].lower() != os.environ["VG_AZURE_TOPIC"].lower():
        raise ValueError("unexpected Event Grid topic")
    if event["eventType"] in ("Microsoft.Resources.ResourceWriteSuccess",
                             "Microsoft.Resources.ResourceDeleteSuccess",
                             "Microsoft.Resources.ResourceActionSuccess"):
        forward(event["id"])


if __name__ == "__main__":
    forward(sys.argv[1])

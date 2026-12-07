"""One fixed provider and one connector per HTTPS function deployment."""
import hashlib
import hmac
import json
import os
import urllib.error

from relay import forward

MAX_BATCH = 5 * 1024 * 1024


def handle(request):
    source = os.environ["VG_HTTP_SOURCE"]
    token = os.environ["VG_SOURCE_TOKEN"]
    if source == "workspace":
        supplied = request.headers.get("X-Goog-Channel-Token", "")
        expected = token
    else:
        supplied = request.headers.get("Authorization", "")
        expected = "Bearer " + token
    if not token or not hmac.compare_digest(supplied.encode(), expected.encode()):
        return "", 401
    if source == "okta" and request.method == "GET":
        challenge = request.headers.get("x-okta-verification-challenge", "")
        if not challenge or len(challenge) > 1024:
            return "", 400
        return {"verification": challenge}, 200
    if request.method != "POST":
        return "", 405
    body = request.stream.read(MAX_BATCH + 1)
    if len(body) > MAX_BATCH:
        return "", 413
    try:
        if source == "workspace":
            if request.headers.get("X-Goog-Channel-ID") != os.environ["VG_CHANNEL_ID"]:
                return "", 403
            if request.headers.get("X-Goog-Resource-State") == "sync":
                return "", 204
            if request.headers.get("X-Goog-Resource-ID") != os.environ["VG_RESOURCE_ID"]:
                return "", 403
            delivery = request.headers["X-Goog-Message-Number"]
        elif source == "okta":
            event = json.loads(body)
            if not event["data"]["events"]:
                return "", 400
            delivery = event["eventId"]
        elif source == "kubernetes":
            batch = json.loads(body)
            if batch["kind"] != "EventList" or batch["apiVersion"] != "audit.k8s.io/v1":
                return "", 400
            if not any(e.get("stage") == "ResponseComplete" and
                       e.get("verb") in ("create", "update", "patch", "delete", "deletecollection") and
                       200 <= e.get("responseStatus", {}).get("code", 0) < 300
                       for e in batch["items"]):
                return "", 200
            delivery = hashlib.sha256(body).hexdigest()
        elif source == "cloudflare":
            # Use a filtered audit Logpush job. One authenticated batch wakes
            # one zone sync. Keep record content compressed and out of logs.
            if not body.startswith(b"\x1f\x8b"):
                return "", 400
            delivery = hashlib.sha256(body).hexdigest()
        else:
            return "", 500
        if not isinstance(delivery, str) or not 1 <= len(delivery.encode()) <= 256:
            return "", 400
    except (ValueError, KeyError, TypeError, AttributeError):
        return "", 400
    try:
        forward(delivery)
    except (urllib.error.URLError, TimeoutError, RuntimeError):
        return "", 503, {"Retry-After": "15"}
    return "", 200

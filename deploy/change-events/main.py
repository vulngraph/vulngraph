"""Google Cloud function entry point for a Pub/Sub CloudEvent."""
import functions_framework
from relay import pubsub_change


@functions_framework.cloud_event
def inventory_changed(event):
    pubsub_change(event["source"], event.data["message"])


@functions_framework.http
def provider_change(request):
    from http_sources import handle
    return handle(request)

"""Feed a provider-shaped message to the shipped relay, using its real HTTPS sender."""
import io
import json
import sys
import aws_lambda
import oci_function
import relay

provider, delivery = sys.argv[1:]
if provider == "aws":
    aws_lambda.handler({"account": "123456789012", "region": "us-east-1", "id": delivery}, None)
elif provider == "gcp":
    relay.pubsub_change("//pubsub.googleapis.com/projects/test-project/topics/feed", {"messageId": delivery})
elif provider == "azure":
    relay.azure_change({"topic": "/subscriptions/test-subscription",
                        "eventType": "Microsoft.Resources.ResourceWriteSuccess", "id": delivery})
elif provider == "oci":
    event = {"source": "objectstorage", "eventType": "com.oraclecloud.objectstorage.updatebucket",
             "eventID": delivery, "data": {"compartmentId": "compartment"}}
    oci_function.handler(None, io.BytesIO(json.dumps(event).encode()))
else:
    relay.forward(delivery)

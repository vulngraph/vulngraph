"""Azure Functions entry point for Event Grid via Service Bus."""
import json
import azure.functions as func
from relay import azure_change

app = func.FunctionApp()


@app.service_bus_queue_trigger(arg_name="message", queue_name="%VG_QUEUE_NAME%",
                              connection="ServiceBusConnection")
def inventory_changed(message: func.ServiceBusMessage):
    azure_change(json.loads(message.get_body()))

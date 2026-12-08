import io
import json
import os
import unittest
from unittest.mock import patch

import oci_function


class BucketEvents(unittest.TestCase):
    @patch.dict(os.environ, {"VG_OCI_COMPARTMENT": "my-compartment"})
    @patch.object(oci_function, "forward")
    def test_scoped_bucket_change(self, send):
        event = {"source": "objectstorage", "eventID": "delivery",
                 "data": {"compartmentId": "my-compartment"}}

        def deliver(operation, **fields):
            body = dict(event, eventType="com.oraclecloud.objectstorage." + operation, **fields)
            oci_function.handler(None, io.BytesIO(json.dumps(body).encode()))

        for operation in ("createbucket", "updatebucket", "deletebucket"):
            deliver(operation)
            send.assert_called_once_with("delivery")
            send.reset_mock()
        deliver("createobject")
        with self.assertRaises(ValueError):
            deliver("updatebucket", data={"compartmentId": "other-compartment"})
        with self.assertRaises(ValueError):
            deliver("updatebucket", source="other-service")
        send.assert_not_called()
        send.side_effect = RuntimeError("sync already running")
        with self.assertRaises(RuntimeError):
            deliver("updatebucket")

    @patch.dict(os.environ, {"VG_OCI_COMPARTMENT": "my-compartment"})
    @patch.object(oci_function, "forward")
    def test_compute_and_cluster_events(self, send):
        for source, operation, id_key in (
            ("ComputeApi", "launchinstance.end", "eventID"),
            ("ComputeApi", "instanceaction.end", "eventID"),
            ("ComputeApi", "updateinstance", "eventID"),
            ("ComputeApi", "terminateinstance.end", "eventID"),
            ("ComputeApi", "attachvnic.end", "eventID"),
            ("virtualNetwork", "updatesecuritylist", "eventID"),
            ("virtualNetwork", "updateroutetable", "eventID"),
            ("virtualNetwork", "updatenetworksecuritygroup", "eventID"),
            ("virtualNetwork", "updatevnic", "eventID"),
            ("ClustersAPI", "createcluster.end", "eventId"),
            ("ClustersAPI", "updatecluster.end", "eventId"),
            ("ClustersAPI", "deletecluster.end", "eventId"),
        ):
            body = {id_key: "delivery", "data": {"compartmentId": "my-compartment"},
                    "source": source, "eventType": f"com.oraclecloud.{source.lower()}.{operation}"}
            invoke = lambda: oci_function.handler(None, io.BytesIO(json.dumps(body).encode()))
            invoke()
            send.assert_called_once_with("delivery")
            send.reset_mock()
            body["eventId"] = "conflicting" if id_key == "eventID" else ""
            with self.assertRaises(ValueError):
                invoke()
            body["eventType"] = "com.oraclecloud.clustersapi.createcluster.begin"
            invoke()
            send.assert_not_called()

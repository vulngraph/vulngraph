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

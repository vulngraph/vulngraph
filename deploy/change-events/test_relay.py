import os
import unittest
from unittest.mock import patch
import relay


class Sources(unittest.TestCase):
    @patch.dict(os.environ, {"VG_PUBSUB_SOURCE": "//pubsub.googleapis.com/projects/p/topics/feed",
                             "VG_AZURE_TOPIC": "/subscriptions/a"})
    @patch.object(relay, "forward")
    def test_scoped_delivery(self, send):
        relay.pubsub_change(os.environ["VG_PUBSUB_SOURCE"], {"messageId": "msg1"})
        send.assert_called_once_with("msg1")
        with self.assertRaises(ValueError):
            relay.pubsub_change("different-topic", {"messageId": "msg2"})
        send.reset_mock()
        event = {"topic": "/SUBSCRIPTIONS/a", "eventType": "Microsoft.Resources.ResourceDeleteSuccess",
                 "id": "delivery"}
        relay.azure_change(event)
        send.assert_called_once_with("delivery")
        relay.azure_change(dict(event, eventType="Microsoft.Resources.ResourceWriteFailure"))
        with self.assertRaises(ValueError):
            relay.azure_change(dict(event, topic="/subscriptions/b"))
        send.assert_called_once()
        send.side_effect = RuntimeError("unavailable")
        with self.assertRaises(RuntimeError):
            relay.azure_change(event)


if __name__ == "__main__":
    unittest.main()

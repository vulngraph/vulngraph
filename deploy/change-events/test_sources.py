import gzip
import io
import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import URLError
from http_sources import handle
import aws_lambda


class Incoming(unittest.TestCase):
    def request(self, source, body=b"", method="POST", headers=None, auth=True):
        with patch.dict(os.environ, {"VG_HTTP_SOURCE": source, "VG_SOURCE_TOKEN": "key",
                                    "VG_CHANNEL_ID": "channel", "VG_RESOURCE_ID": "resource"}):
            h = {"Authorization": "Bearer key", "X-Goog-Channel-Token": "key"} if auth else {}
            h.update(headers or {})
            return handle(SimpleNamespace(method=method, headers=h, stream=io.BytesIO(body)))

    @patch("http_sources.forward")
    def test_all_sources(self, send):
        workspace = {"X-Goog-Channel-ID": "channel", "X-Goog-Resource-ID": "resource",
                     "X-Goog-Message-Number": "10", "X-Goog-Resource-State": "CREATE_USER"}
        okta = json.dumps({"eventId": "evt", "data": {"events": [{"uuid": "id"}]}}).encode()
        def audit(verb):
            return json.dumps({"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": [
                {"stage": "ResponseComplete", "verb": verb, "responseStatus": {"code": 200}}]}).encode()
        for source, body, headers in (("workspace", b"", workspace), ("okta", okta, {}),
                                      ("kubernetes", audit("patch"), {}), ("cloudflare", gzip.compress(b"{}"), {})):
            with self.subTest(source=source):
                send.reset_mock(); send.side_effect = None
                self.assertEqual(self.request(source, body, headers=headers, auth=False)[1], 401)
                send.assert_not_called()
                self.assertEqual(self.request(source, body, headers=headers)[1], 200)
                send.assert_called_once()
                send.side_effect = URLError("unavailable")
                self.assertEqual(self.request(source, body, headers=headers)[1], 503)
        send.reset_mock()
        self.assertEqual(self.request("workspace", headers=dict(workspace, **{"X-Goog-Channel-ID":"wrong"}))[1],403)
        self.assertEqual(self.request("workspace", headers=dict(workspace, **{"X-Goog-Resource-State":"sync"}))[1],204)
        self.assertEqual(self.request("okta", method="GET", headers={"x-okta-verification-challenge":"abc"}), ({"verification":"abc"},200))
        self.assertEqual(self.request("kubernetes",audit("list"))[1],200)
        self.assertEqual(self.request("cloudflare",b"malformed")[1],400)
        send.assert_not_called()

    @patch.dict(os.environ, {"VG_AWS_ACCOUNT":"123456789012","VG_AWS_REGION":"us-east-1"})
    @patch("aws_lambda.forward")
    def test_aws_scope(self, send):
        e={"account":"123456789012","region":"us-east-1","id":"evt"}
        aws_lambda.handler(e,None)
        with self.assertRaises(ValueError):
            aws_lambda.handler(dict(e,account="999999999999"),None)
        send.assert_called_once_with("evt")

"""Unit tests for sanctum.llm — URL/redirect hardening (no real backend)."""
import io
import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
import urllib.error

from sanctum.llm import (LLMError, _check_url, _post_json, chat_completions_full,
                         list_models)


class _RedirectToOtherOrigin(BaseHTTPRequestHandler):
    target = None  # set per-test: full URL on another port

    def do_POST(self):
        self.send_response(302)
        self.send_header("Location", self.target)
        self.end_headers()

    def log_message(self, *a):
        pass


class _SameOriginRedirect(BaseHTTPRequestHandler):
    def _handle(self):
        if self.path == "/v1/chat/completions":
            self.send_response(302)
            self.send_header("Location", "/v1/redirected")
            self.end_headers()
        else:
            body = json.dumps(
                {"choices": [{"message": {"role": "assistant",
                                          "content": "ok"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    # urllib turns a 302-redirected POST into a GET: serve both.
    do_POST = _handle
    do_GET = _handle

    def log_message(self, *a):
        pass


def _serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _BigError(BaseHTTPRequestHandler):
    def do_POST(self):
        body = b"x" * (2 * 1024 * 1024)
        self.send_response(500)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestErrorBodyCap(unittest.TestCase):
    def test_huge_error_body_does_not_hang_or_oom(self):
        srv = _serve(_BigError)
        try:
            t0 = __import__("time").time()
            with self.assertRaises(LLMError) as cm:
                chat_completions_full(
                    "http://127.0.0.1:%d/v1" % srv.server_address[1],
                    "m", [{"role": "user", "content": "hi"}], timeout=10)
            self.assertIn("HTTP 500", str(cm.exception))
            # Must fail fast: only the first 8k of the 2MB body is read.
            self.assertLess(__import__("time").time() - t0, 5)
        finally:
            srv.shutdown()
            srv.server_close()


class TestUrlChecks(unittest.TestCase):
    def test_non_http_refused(self):
        for bad in ("file:///etc/passwd", "ftp://x/y", "gopher://x",
                    "not-a-url", ""):
            with self.assertRaises(LLMError, msg=bad):
                _check_url(bad)

    def test_http_ok(self):
        _check_url("http://127.0.0.1:1/v1")  # no network, just parsing

    def test_http_no_host_refused(self):
        for bad in ("http://", "https://", "http://:80", "https:///path"):
            with self.assertRaises(LLMError, msg=bad):
                _check_url(bad)


class TestRedirects(unittest.TestCase):
    def test_cross_origin_redirect_refused(self):
        other = _serve(_SameOriginRedirect)
        other_port = other.server_address[1]
        redir = _serve(_RedirectToOtherOrigin)
        _RedirectToOtherOrigin.target = (
            "http://127.0.0.1:%d/v1/chat/completions" % other_port)
        try:
            with self.assertRaises(LLMError) as cm:
                chat_completions_full(
                    "http://127.0.0.1:%d/v1" % redir.server_address[1],
                    "m", [{"role": "user", "content": "hi"}], timeout=5)
            self.assertIn("cross-origin", str(cm.exception))
        finally:
            redir.shutdown()
            redir.server_close()
            other.shutdown()
            other.server_close()

    def test_same_origin_redirect_followed(self):
        srv = _serve(_SameOriginRedirect)
        try:
            msg = chat_completions_full(
                "http://127.0.0.1:%d/v1" % srv.server_address[1],
                "m", [{"role": "user", "content": "hi"}], timeout=5)
            self.assertEqual(msg.get("content"), "ok")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()


class TestResponseCapAndChoiceOrder(unittest.TestCase):
    """Deep-8 S18/S19: response-size cap and first-choice selection."""

    def test_read_is_capped_at_max_response_bytes(self):
        # Deep-8 S18: the client must never ask for more than the 10MB cap.
        from unittest import mock

        recorded = {}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                recorded["n"] = n
                return b'{"choices": [{"message": {"content": "hi"}}]}'

        class FakeOpener:
            def open(self, req, timeout=None):
                return FakeResp()

        with mock.patch("urllib.request.build_opener",
                        return_value=FakeOpener()):
            msg = chat_completions_full("http://127.0.0.1:1/v1", "m",
                                        [{"role": "user", "content": "hi"}])
        self.assertEqual(msg["content"], "hi")
        self.assertLessEqual(recorded["n"], 10 * 1024 * 1024)

    def test_first_choice_is_used(self):
        # Deep-8 S19: with several choices, the first one wins.
        from unittest import mock
        from sanctum import llm
        body = {"choices": [{"message": {"content": "first"}},
                           {"message": {"content": "second"}}]}
        with mock.patch.object(llm, "_post_json", return_value=body):
            msg = chat_completions_full("http://127.0.0.1:1/v1", "m",
                                        [{"role": "user", "content": "hi"}])
        self.assertEqual(msg["content"], "first")


class TestPostJsonRobustness(unittest.TestCase):
    @mock.patch("urllib.request.build_opener")
    def test_post_json_timeout_raises_clean_error(self, mock_build):
        opener = mock.MagicMock()
        opener.open.side_effect = socket.timeout("timed out")
        mock_build.return_value = opener
        with self.assertRaises(LLMError) as cm:
            _post_json("http://127.0.0.1:1/chat/completions", {}, None, 1)
        self.assertIn("timed out", str(cm.exception))

    @mock.patch("urllib.request.build_opener")
    def test_post_json_closes_http_error_stream(self, mock_build):
        opener = mock.MagicMock()
        err_fp = io.BytesIO(b"error details")
        err = urllib.error.HTTPError("http://127.0.0.1:1", 500, "Internal Server Error", {}, err_fp)
        close_spy = mock.MagicMock(wraps=err.close)
        err.close = close_spy
        opener.open.side_effect = err
        mock_build.return_value = opener
        with self.assertRaises(LLMError) as cm:
            _post_json("http://127.0.0.1:1/chat/completions", {}, None, 1)
        self.assertIn("HTTP 500", str(cm.exception))
        self.assertTrue(close_spy.called)


class TestChatCompletionsValidation(unittest.TestCase):
    @mock.patch("sanctum.llm._post_json", return_value={"choices": [{"message": None}]})
    def test_chat_completions_full_null_message_raises_value_error(self, _):
        with self.assertRaises(ValueError) as cm:
            chat_completions_full("http://127.0.0.1:1/v1", "m",
                                  [{"role": "user", "content": "hi"}])
        self.assertIn("message", str(cm.exception))


class TestListModelsRobustness(unittest.TestCase):
    @mock.patch("sanctum.llm._request_json", return_value={"data": None})
    def test_list_models_null_data_does_not_crash(self, _):
        self.assertEqual(list_models("http://127.0.0.1:1/v1"), [])

    @mock.patch("sanctum.llm._request_json", return_value={"data": ["x"]})
    def test_list_models_non_dict_data_does_not_crash(self, _):
        self.assertEqual(list_models("http://127.0.0.1:1/v1"), [])

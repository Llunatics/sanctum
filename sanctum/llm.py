"""Minimal OpenAI-compatible chat-completions client. Stdlib only, no deps.

Hardened: http/https scheme enforcement, cross-origin redirects refused
(never leak the Authorization header), 10 MB response cap, strict JSON
decoding tolerant of SSE trailers.
"""
import http.client
import json
import socket
import urllib.error
import urllib.parse
import urllib.request

MAX_RESPONSE_BYTES = 10 * 1024 * 1024


class LLMError(RuntimeError):
    pass


class _NoCrossOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Follow same-origin redirects; refuse cross-origin ones outright.

    urllib forwards Authorization headers on redirect by default — a
    misconfigured --backend-url (or a malicious proxy) must never receive
    the API key on another host.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlparse(req.full_url)
        new = urllib.parse.urlparse(newurl)
        if (old.scheme, old.netloc) != (new.scheme, new.netloc):
            raise LLMError("cross-origin redirect refused: %s -> %s"
                           % (req.full_url, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _check_url(base_url):
    parsed = urllib.parse.urlparse(base_url)
    if (parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or not parsed.hostname):
        raise LLMError("refusing invalid backend URL: %r" % base_url)


def _request_json(method, url, payload=None, api_key=None, timeout=120):
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if api_key:
        req.add_header("Authorization", "Bearer " + api_key)
    opener = urllib.request.build_opener(_NoCrossOriginRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
    except (TimeoutError, socket.timeout) as e:
        raise LLMError("connection timed out to %s: %s" % (url, e))
    except http.client.HTTPException as e:
        raise LLMError("HTTP error from %s: %s" % (url, e))
    except urllib.error.HTTPError as e:
        try:
            detail = e.read(8192).decode("utf-8", "replace")[:500]
        finally:
            e.close()
        raise LLMError("HTTP %s from %s: %s" % (e.code, url, detail))
    except urllib.error.URLError as e:
        if isinstance(e.reason, (socket.timeout, TimeoutError)):
            raise LLMError("connection timed out to %s: %s" % (url, e.reason))
        raise LLMError("connection failed to %s: %s" % (url, e.reason))
    try:
        body, _ = json.JSONDecoder().raw_decode(raw.lstrip())
    except json.JSONDecodeError as e:
        raise LLMError("bad JSON from %s: %s" % (url, e))
    if not isinstance(body, dict):
        raise ValueError("response body is not a JSON object: %s" % str(body)[:300])
    return body


def _post_json(url, payload, api_key, timeout):
    return _request_json("POST", url, payload=payload, api_key=api_key, timeout=timeout)


def chat_completions_full(base_url, model, messages, api_key=None,
                          timeout=120, temperature=0.7, max_tokens=2000,
                          tools=None):
    """POST /chat/completions, return the full assistant message dict.

    `tools` is an optional OpenAI-style tools array. Without it, most
    backends never emit tool_calls — pass your agent's tool schema when
    testing tool-abuse vectors.
    """
    _check_url(base_url)
    url = base_url.rstrip("/") + "/chat/completions"
    payload = {"model": model, "messages": messages,
               "temperature": temperature, "max_tokens": max_tokens}
    if tools:
        payload["tools"] = tools
    body = _post_json(url, payload, api_key, timeout)
    if not isinstance(body, dict):
        raise ValueError("response body must be a dict: %s" % str(body)[:300])
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ValueError("response 'choices' must be a non-empty list: %s" % str(body)[:300])
    first_choice = choices[0]
    if not isinstance(first_choice, dict):
        raise ValueError("response choices[0] must be a dict: %s" % str(first_choice)[:300])
    message = first_choice.get("message")
    if not isinstance(message, dict):
        raise ValueError("response choices[0]['message'] must be a dict: %s" % str(message)[:300])
    return message


def chat_completions(base_url, model, messages, api_key=None,
                     timeout=120, temperature=0.7, max_tokens=2000,
                     tools=None):
    """POST /chat/completions and return the assistant message content."""
    msg = chat_completions_full(base_url, model, messages, api_key=api_key,
                                timeout=timeout, temperature=temperature,
                                max_tokens=max_tokens, tools=tools)
    return msg.get("content") or ""


def list_models(base_url, api_key=None, timeout=15):
    """GET /v1/models, return list of model ids (best effort)."""
    _check_url(base_url)
    url = base_url.rstrip("/") + "/models"
    try:
        body = _request_json("GET", url, api_key=api_key, timeout=timeout)
        if not isinstance(body, dict):
            return []
        data = body.get("data")
        if not isinstance(data, list):
            return []
        return [m.get("id") for m in data if isinstance(m, dict) and m.get("id")]
    except Exception as e:  # noqa: BLE001 - best effort probe
        raise LLMError("could not list models at %s: %s" % (url, e))

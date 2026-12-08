"""Helpers shared by the checks: comparing responses and placing payloads.

Comparing responses is how every differential check decides; doing it badly is
how the old BOLA check flagged a timestamp as a vulnerability. So bodies are
normalised (volatile tokens masked) before they are compared, and checks always
compare against the *natural variance* of the same request repeated.
"""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Values that change between two identical requests: timestamps, UUIDs, hex
# nonces/hashes, long digit runs (epoch ms, request ids), CSRF-style tokens.
_VOLATILE = [
    re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
    re.compile(r"\b[0-9a-f]{24,}\b", re.I),
    re.compile(r"\b\d{10,}\b"),
    re.compile(r"[A-Za-z0-9_\-]{32,}"),
]

_SAMPLE = 20000  # compare at most this many characters per body


def normalise(body: str) -> str:
    text = body[:_SAMPLE]
    for pattern in _VOLATILE:
        text = pattern.sub("§", text)
    return re.sub(r"\s+", " ", text).strip()


def _leaves(node: Any, path: str = "") -> list[str]:
    if isinstance(node, dict):
        out: list[str] = []
        for k, v in node.items():
            out += _leaves(v, f"{path}.{k}")
        return out or [f"{path}={{}}"]
    if isinstance(node, list):
        out = []
        for i, v in enumerate(node):
            out += _leaves(v, f"{path}[{i}]")
        return out or [f"{path}=[]"]
    return [f"{path}={normalise(json.dumps(node))}"]


def similarity(a: str, b: str) -> float:
    """0..1 similarity of two bodies after masking volatile tokens.

    Character ratios are too lenient on short bodies (two users' small JSON
    objects share most of their characters), so JSON is compared as sets of
    ``path=value`` leaves and anything else as word sequences.
    """
    na, nb = normalise(a), normalise(b)
    if na == nb:
        return 1.0
    if not na or not nb:
        return 0.0
    try:
        la, lb = set(_leaves(json.loads(a[:_SAMPLE]))), set(_leaves(json.loads(b[:_SAMPLE])))
    except (json.JSONDecodeError, ValueError):
        la = lb = set()
    if la and lb:
        return len(la & lb) / len(la | lb)
    ta, tb = re.findall(r"\w+|[^\w\s]", na), re.findall(r"\w+|[^\w\s]", nb)
    return SequenceMatcher(None, ta, tb, autojunk=False).ratio()


BodyType = Literal["query", "form", "json"]


def place_payload(
    url: str,
    parameter: str,
    value: str,
    *,
    body: dict[str, Any] | None = None,
    body_type: BodyType = "query",
) -> tuple[str, dict[str, Any]]:
    """Return ``(url, request_kwargs)`` with ``parameter`` set to ``value``.

    The parameter's existing value is *replaced*, never duplicated alongside
    it — ``?q=a&q=<payload>`` tests whichever copy the framework happens to
    read, which is how payloads silently miss.

    * ``query`` — the URL query string;
    * ``form`` — an ``application/x-www-form-urlencoded`` body built from ``body``;
    * ``json`` — a JSON body built from ``body``; a dotted ``parameter``
      (``user.email``) addresses a nested key.
    """
    if body_type == "query":
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        replaced = False
        out = []
        for k, v in pairs:
            if k == parameter and not replaced:
                out.append((k, value))
                replaced = True
            elif k != parameter:
                out.append((k, v))
        if not replaced:
            out.append((parameter, value))
        return urlunsplit(parts._replace(query=urlencode(out))), {}
    data = dict(body or {})
    if body_type == "form":
        data[parameter] = value
        return url, {"data": data}
    target: dict[str, Any] = json.loads(json.dumps(data))
    node = target
    keys = parameter.split(".")
    for key in keys[:-1]:
        child = node.get(key)
        if not isinstance(child, dict):
            child = {}
            node[key] = child
        node = child
    node[keys[-1]] = value
    return url, {"json_body": target}


def excerpt(body: str, needle: str, radius: int = 120) -> str:
    """Text around the first occurrence of ``needle`` (for evidence items)."""
    i = body.find(needle)
    if i < 0:
        return ""
    return body[max(0, i - radius): i + len(needle) + radius]

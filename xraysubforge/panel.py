"""Fetching a user's subscription from the panel (shared by the public route and the admin preview)."""
import sys
import re
from secrets import compare_digest

from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

import requests


LOCAL_TOKEN = re.compile(r"[A-Za-z0-9_-]{22,64}")


def fixed_raw_url(panel):
    url = panel.get("raw_url") or ""
    return bool(url and "{id}" not in url and panel.get("raw_url_append_id") is False)


def token_url_template(url):
    """Replace a pasted token value without rewriting other query parameters."""
    try:
        parts = urlsplit(url)
        query = parts.query.split("&")
        indexes = [i for i, part in enumerate(query)
                   if any(key == "token" for key, _ in parse_qsl(part, keep_blank_values=True))]
        if not indexes:
            return url
        if len(indexes) != 1:
            return ""
        i = indexes[0]
        if "{id}" in url.replace(query[i], "", 1):
            return ""
        query[i] = query[i].partition("=")[0] + "={id}"
        return urlunsplit(parts._replace(query="&".join(query)))
    except ValueError:
        return url


def query_token_url(panel, key="raw_url"):
    try:
        return ("token", "{id}") in parse_qsl(urlsplit(panel.get(key) or "").query)
    except ValueError:
        return False


def valid_query_token(token):
    return 0 < len(token) <= 2048 and all(c.isprintable() and not c.isspace() for c in token)


def accepts_raw_token(panel, token):
    expected = panel.get("raw_url_local_token", "")
    return bool(LOCAL_TOKEN.fullmatch(expected) and LOCAL_TOKEN.fullmatch(token)
                and compare_digest(expected, token))


def raw_upstream_url(panel):
    """Resolve the stored token in a raw URL template without adding the local ID."""
    url = panel.get("raw_url") or ""
    if "{token}" not in url:
        return url
    token = panel.get("raw_url_upstream_token")
    if not token:
        raise PanelError("the upstream token is not set", 503)
    return url.replace("{token}", quote(token, safe=""))


class PanelError(Exception):
    def __init__(self, message, status):
        super().__init__(message)
        self.message, self.status = message, status


def with_id(url, subid, append=True):
    """Replace {id}; otherwise append the id unless this is a complete fixed URL."""
    if "{id}" in url:
        return url.replace("{id}", quote(subid, safe=""))
    if not append:
        return url
    parts = urlsplit(url)
    path = parts.path.rstrip("/") + "/" + subid
    return urlunsplit(parts._replace(path=path))


def fetch_raw(url, panel, subid, append_id=True):
    """The panel's reply for this id at `url` (any format) -> requests.Response. Raises PanelError. Never prints the URL."""
    if not url:
        raise PanelError("not found", 404)
    target = with_id(url, subid, append=append_id)
    try:
        r = requests.get(target, headers=panel["headers"], timeout=panel["timeout"], verify=panel["verify_tls"])
    except requests.RequestException as e:
        print("[panel] unreachable: %s" % type(e).__name__, file=sys.stderr, flush=True)
        raise PanelError("panel unreachable", 502)
    if r.status_code == 404:
        raise PanelError("not found", 404)
    if r.status_code != 200:
        raise PanelError("panel returned %d" % r.status_code, 502)
    return r


def probe(panel, subid):
    """How the panel answers for this id -> "ok" (it has configs), "empty" (200 with nothing in it) or the HTTP status
    (int) when it is not 200. Raises PanelError when the panel cannot be reached. Never prints the URL."""
    url = raw_upstream_url(panel) if panel.get("source") == "raw" else panel["url"]
    if not url:
        raise PanelError("the panel address is not set", 503)
    try:
        append_id = not (panel.get("source") == "raw" and fixed_raw_url(panel))
        r = requests.get(with_id(url, subid, append=append_id), headers=panel["headers"], timeout=panel["timeout"],
                         verify=panel["verify_tls"])
    except requests.RequestException:
        raise PanelError("panel unreachable", 502)
    if r.status_code != 200:
        return r.status_code
    return "empty" if r.content.strip() in (b"", b"[]", b"{}", b"null") else "ok"


def raw_configs(panel, subid):
    """-> (response, configs built from the links of the raw subscription). Raises PanelError."""
    from .links import link_to_config, parse_raw
    if not panel.get("raw_url"):
        raise PanelError("panel.raw_url is not set in config.json", 503)
    r = fetch_raw(raw_upstream_url(panel), panel, subid, append_id=not fixed_raw_url(panel))
    configs = [c for c in (link_to_config(x, panel.get("json_template")) for x in parse_raw(r.content)) if c]
    return r, configs


def fetch_panel(panel, subid):
    """-> (response, list of configs, parsed JSON). Raises PanelError. Never prints the URL: it holds the secret id.
    With panel.source "raw" the configs are built from the raw subscription's links."""
    if panel.get("source") == "raw":
        r, configs = raw_configs(panel, subid)
        return r, configs, configs
    if not panel["url"]:
        raise PanelError("panel.url is not set in config.json", 503)
    r = fetch_raw(panel["url"], panel, subid)
    try:
        data = r.json()
    except ValueError:
        raise PanelError("panel did not return JSON", 502)
    configs = data if isinstance(data, list) else [data] if isinstance(data, dict) else None
    if configs is None:
        raise PanelError("unexpected panel response", 502)
    return r, configs, data

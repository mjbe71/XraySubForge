"""The HTTP service: fetch the panel's JSON subscription, apply the rules, return the result."""
import json
import re
import sys

from flask import Flask, Response, redirect, request

from . import admin
from .config import ConfigStore
from .engine import process
from .matching import match
from .links import config_links, encode_raw
from .output import finalize_fakedns
from .panel import (PanelError, accepts_raw_token, fetch_panel, fetch_raw, fixed_raw_url, query_token_url,
                    raw_configs, raw_upstream_url, valid_query_token, with_id)
from .profiles import Resolver, load_profiles


def flatten_xhttp_settings(stream):
    if not isinstance(stream, dict):
        return
    for key in ("xhttpSettings", "splithttpSettings"):
        settings = stream.get(key)
        if not isinstance(settings, dict):
            continue
        extra = settings.pop("extra", None)
        if isinstance(extra, dict):
            for name, value in extra.items():
                if name != "extra":
                    settings.setdefault(name, value)
        flatten_xhttp_settings(settings.get("downloadSettings"))


def normalize_raw_outbounds(configs):
    """Write outbounds from a raw subscription in the format expected by current Xray."""
    for config in configs:
        if not isinstance(config, dict):
            continue
        for outbound in config.get("outbounds") or []:
            if not isinstance(outbound, dict):
                continue
            flatten_xhttp_settings(outbound.get("streamSettings"))
            if outbound.get("protocol") != "vless":
                continue
            settings = outbound.get("settings")
            servers = settings.get("vnext") if isinstance(settings, dict) else None
            if not isinstance(servers, list) or len(servers) != 1 or not isinstance(servers[0], dict):
                continue
            server = servers[0]
            if "address" not in server or "port" not in server:
                continue
            users = server.get("users")
            if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict):
                continue
            flat = {"encryption": "none", **users[0], "address": server["address"], "port": server["port"]}
            flat.update({k: v for k, v in settings.items() if k != "vnext"})
            outbound["settings"] = flat


def needs_account(conf, configs):
    """True when one of this user's configs is matched by an enabled chain (only then is an account of any use)."""
    chains = [c for c in conf["chains"] if c.get("enabled", True) and c.get("account") != "shared" and (
        c.get("mode") != "hops" or any(h.get("from") == "warp" and h.get("account") != "shared" for h in c.get("hops") or []))]
    from .blocks import copy_targets
    if not chains:
        return False
    for cfg in configs:
        if not isinstance(cfg, dict):
            continue
        if any(match(c.get("exit_when"), cfg) for c in chains):
            return True
        for target in copy_targets(cfg, conf.get("blocks") or {}):
            if any(match(c.get("exit_when"), dict(cfg, block_copy={"id": target})) for c in chains):
                return True
    return False


def create_app(store=None, resolver=None):
    store = store or ConfigStore()
    profiles = load_profiles(store)                 # the default profile (config.json) first, then profiles/*.json
    resolver = resolver or Resolver()
    accounts = profiles[0].accounts
    app = Flask(__name__)
    app.config["JSON_AS_ASCII"] = False
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024

    def text(msg, code):
        return Response(msg + "\n", status=code, mimetype="text/plain")

    @app.get("/healthz")
    def healthz():
        return text("ok", 200)

    def pass_through(panel, r):
        """The panel's reply exactly as it came (body and content type), plus the headers listed in panel.pass_headers."""
        resp = Response(r.content, status=200)
        resp.headers["Content-Type"] = r.headers.get("Content-Type", "application/octet-stream")
        for name in panel["pass_headers"]:
            if name in r.headers:
                resp.headers[name] = r.headers[name]
        return resp

    def uses_raw_url(kind, panel):
        return kind == "raw_url" or (kind == "sub" and panel["source"] == "raw")

    def protects_raw_url(kind, panel):
        return uses_raw_url(kind, panel) and fixed_raw_url(panel)

    def forwards_query_token(kind, panel):
        if uses_raw_url(kind, panel):
            return query_token_url(panel)
        return kind == "sub" and query_token_url(panel, "url")

    def choose(candidates, subid, kind, query_token):
        host = request.host.split(":")[0].lower()
        bound = [p for p in candidates if host in p.hosts()]
        regular, matched = [], []
        for prof in bound or candidates:
            panel = prof.store.get()["panel"]
            if protects_raw_url(kind, panel):
                if accepts_raw_token(panel, subid):
                    matched.append(prof)
            elif query_token == forwards_query_token(kind, panel):
                regular.append(prof)
        if matched:
            return matched[0] if len(matched) == 1 else None
        if query_token:
            return regular[0] if len(regular) == 1 else None
        return resolver.pick(regular, subid) if regular else None

    def checked(prof, subid, kind):
        """-> (conf, panel, error response or None): the id check and the browser redirect shared by every format."""
        conf = prof.store.get()
        panel = conf["panel"]
        if forwards_query_token(kind, panel):
            return (conf, panel, None) if "subid" not in request.view_args else (conf, None, text("not found", 404))
        if not re.search(conf["server"]["subid_regex"], subid):
            return conf, None, text("not found", 404)
        if protects_raw_url(kind, panel):
            if not accepts_raw_token(panel, subid):
                return conf, None, text("not found", 404)
            return conf, panel, None
        if "subid" not in request.view_args:
            return conf, None, text("not found", 404)
        if panel["page_url"] and "text/html" in request.headers.get("Accept", ""):
            return conf, panel, redirect(with_id(panel["page_url"], subid), code=302)
        return conf, panel, None

    def sub(prof, subid):
        accounts = prof.accounts
        conf, panel, early = checked(prof, subid, "sub")
        if early is not None:
            return early
        from_raw = panel["source"] == "raw"
        if panel["mode"] != "proxy" and not (panel["raw_url"] if from_raw else panel["url"]):
            return text("panel.%s is not set in config.json" % ("raw_url" if from_raw else "url"), 503)
        if panel["mode"] == "proxy":                     # each format is optional: an empty URL turns that format off
            try:
                if from_raw:                             # the links, only turned into JSON
                    if not panel["raw_url"]:
                        return text("not found", 404)
                    r, configs = raw_configs(panel, subid)
                    return json_reply(panel, r, configs, "raw-convert")
                resp = pass_through(panel, fetch_raw(panel["url"], panel, subid))
                resp.headers["X-SubForge-JSON"] = "proxy"
                return resp
            except PanelError as e:
                return text(e.message, e.status)
        try:
            r, configs, data = fetch_panel(panel, subid)
        except PanelError as e:
            return text(e.message, e.status)
        mode = "engine"
        try:
            if conf["accounts"]["register"]["enabled"] and needs_account(conf, configs):
                accounts.ensure(subid)
            out, _ = process(configs, conf, subid=subid, accounts=accounts.get(), params=request.args.to_dict())
        except Exception as e:   # better to hand out the panel's own configs than nothing
            print("[server] processing failed (%s: %s); passing the panel's response through"
                  % (type(e).__name__, e), file=sys.stderr, flush=True)
            out = configs
            mode = "fallback"
        body = out[0] if isinstance(data, dict) and len(out) == 1 else out
        return json_reply(panel, r, body, mode)

    def json_reply(panel, r, body, mode):
        configs = body if isinstance(body, list) else [body]
        if panel["source"] == "raw":
            normalize_raw_outbounds(configs)
        for config in configs:
            if isinstance(config, dict):
                finalize_fakedns(config)
        resp = Response(json.dumps(body, ensure_ascii=False), mimetype="application/json")
        for name in panel["pass_headers"]:
            if name in r.headers:
                resp.headers[name] = r.headers[name]
        resp.headers["X-SubForge-JSON"] = mode
        return resp

    def raw_engine(prof, conf, panel, subid):
        accounts = prof.accounts
        """The raw format with the rules applied: links -> configs -> rules -> links (what a link cannot carry is left out)."""
        r, configs = raw_configs(panel, subid)
        try:
            out, _ = process(configs, conf, subid=subid, accounts=accounts.get(), params=request.args.to_dict())
            links = [x for c in out for x in config_links(c)]
        except Exception as e:
            print("[server] raw processing failed (%s: %s); passing the panel's links through" % (type(e).__name__, e),
                  file=sys.stderr, flush=True)
            return pass_through(panel, r)
        resp = Response(encode_raw(links), mimetype="text/plain")
        for name in panel["pass_headers"]:
            if name in r.headers:
                resp.headers[name] = r.headers[name]
        return resp

    def other_format(url_key):
        def view(prof, subid):
            conf, panel, early = checked(prof, subid, url_key)
            if early is not None:
                return early
            try:
                if url_key == "raw_url" and panel["mode"] != "proxy" and panel["raw_mode"] == "engine" and panel["raw_url"]:
                    return raw_engine(prof, conf, panel, subid)
                append_id = not (url_key == "raw_url" and fixed_raw_url(panel))
                url = raw_upstream_url(panel) if url_key == "raw_url" else panel[url_key]
                return pass_through(panel, fetch_raw(url, panel, subid, append_id=append_id))
            except PanelError as e:
                return text(e.message, e.status)
        return view

    # one URL rule per distinct path; profiles that share a path are told apart per request (see profiles.py)
    by_path = {}
    for prof in profiles:
        server = prof.store.get()["server"]
        for kind, key in (("sub", "route"), ("raw_url", "raw_route"), ("clash_url", "clash_route")):
            path = server[key].rstrip("/")
            if not path:                            # fixed at startup; an empty path turns that format off
                continue
            if any(k != kind and pth == path for k, pth in by_path):
                print("[server] profile %s: %s %s is already used by another format; skipped" % (prof.name, key, path),
                      file=sys.stderr, flush=True)
                continue
            by_path.setdefault((kind, path), []).append(prof)

    def make_view(kind, candidates):
        handler = sub if kind == "sub" else other_format(kind)

        def view(subid=None):
            query_token = subid is None
            if query_token:
                tokens = request.args.getlist("token")
                if len(tokens) != 1 or not valid_query_token(tokens[0]):
                    return text("not found", 404)
                subid = tokens[0]
            prof = choose(candidates, subid, kind, query_token)
            if prof is None:
                return text("not found", 404)
            panel = prof.store.get()["panel"]
            protected = protects_raw_url(kind, panel)
            if query_token and not (protected or forwards_query_token(kind, panel)):
                return text("not found", 404)
            if not (panel["source"] == "raw" and fixed_raw_url(panel)):
                prof.accounts.tick()
            resp = handler(prof, subid)
            if protected or query_token:
                resp.headers["Cache-Control"] = "private, no-store"
                resp.headers["Referrer-Policy"] = "no-referrer"
            return resp
        return view

    for n, ((kind, path), candidates) in enumerate(by_path.items()):
        view = make_view(kind, candidates)
        app.add_url_rule(path + "/<subid>", "fmt%d" % n, view)
        if kind != "clash_url":
            app.add_url_rule(path, "fmt_query%d" % n, view, strict_slashes=False)
    admin.register(app, store)
    app.store = store
    app.accounts = accounts
    app.profiles = profiles
    return app

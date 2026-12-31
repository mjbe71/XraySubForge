"""The `output` section: settings applied to every returned config after groups and chains were built.

Everything is off unless the admin turns it on, so an empty section changes nothing. Typical uses: separate socks/http
inbounds (some apps do not work with `mixed`), a `dns-out` outbound, base routing rules, a dedicated DNS for the
domains of the proxies themselves, blocking QUIC, and sizing the observatory/balancer settings from the member count.
"""
import copy
import ipaddress
import re

from .matching import NON_PROXY, dig, match

QUIC_DOMAINS = ["googlevideo.com", "youtube.com", "ytimg.com", "ggpht.com", "gstatic.com", "gvt1.com",
                "googleusercontent.com", "googlesyndication.com", "instagram.com", "cdninstagram.com",
                "facebook.com", "fbcdn.net", "fbsbx.com"]

DIRECT_RULES = [
    {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
    {"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"},
    {"type": "field", "domain": ["domain:ir", "geosite:category-ir"], "outboundTag": "direct"},
    {"type": "field", "ip": ["geoip:ir"], "outboundTag": "direct"},
]

DOMESTIC_IPS = ["223.5.5.5"]
DOMESTIC_DOMAINS = [["geosite:private"], ["domain:ir", "geosite:category-ir"]]

SNIFFING = {"destOverride": ["http", "tls", "quic", "fakedns"], "enabled": True, "routeOnly": False}

KEYS = {"enabled", "when", "dns_out", "split_inbounds", "block_udp_443", "quic_domains", "sniff_override", "route_only", "socks_port", "http_port", "base_rules",
        "dns", "fakedns", "dedicated_dns", "direct_dns", "sampling", "panel_balancers", "replace_routing", "domain_strategy"}


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def check_output(raw):
    """-> list of problem messages for the `output` section (the section itself is kept as given when it is an object)."""
    from .matching import check_when
    p = []
    for k, v in raw.items():
        if k not in KEYS and not k.startswith("_"):
            p.append("output.%s: unknown key; ignored" % k)
    for k in ("enabled", "dns_out", "split_inbounds", "block_udp_443", "replace_routing"):
        if k in raw and not isinstance(raw[k], bool):
            p.append("output.%s: must be true or false" % k)
    p += check_when(raw.get("when"), "output.when")
    if "sniff_override" in raw and not (isinstance(raw["sniff_override"], list) and all(isinstance(x, str) for x in raw["sniff_override"])):
        p.append("output.sniff_override: must be a list of strings (http, tls, quic, fakedns)")
    if "route_only" in raw and not isinstance(raw["route_only"], bool):
        p.append("output.route_only: must be true or false")
    for k in ("socks_port", "http_port"):
        if k in raw and not (_int(raw[k]) and 1 <= raw[k] <= 65535):
            p.append("output.%s: must be a port number 1-65535" % k)
    if "quic_domains" in raw and not (isinstance(raw["quic_domains"], list) and all(isinstance(x, str) for x in raw["quic_domains"])):
        p.append("output.quic_domains: must be a list of strings")
    br = raw.get("base_rules")
    if br is not None and not (isinstance(br, bool) or (isinstance(br, list) and all(isinstance(x, dict) for x in br))):
        p.append("output.base_rules: must be true, false or a list of routing rules")
    def strings(v):
        return isinstance(v, list) and all(isinstance(x, str) and x for x in v)
    dns = raw.get("dns")
    if dns is not None:
        if not isinstance(dns, dict):
            p.append("output.dns: must be an object (hosts, servers, servers_at and any other key of Xray's dns)")
        else:
            if "hosts" in dns and not isinstance(dns["hosts"], dict):
                p.append("output.dns.hosts: must be an object (name -> address or list of addresses)")
            if "servers" in dns and not (isinstance(dns["servers"], list) and all(isinstance(x, (str, dict)) for x in dns["servers"])):
                p.append("output.dns.servers: must be a list of addresses or server objects")
            if "tag" in dns and not (isinstance(dns["tag"], str) and dns["tag"]):
                p.append("output.dns.tag: must be a non-empty string")
            if dns.get("servers_at", "replace") not in ("replace", "first", "last"):
                p.append('output.dns.servers_at: must be "replace", "first" or "last"')
    dd = raw.get("dedicated_dns")
    fake = raw.get("fakedns", False)
    if not isinstance(fake, (bool, dict)):
        p.append("output.fakedns: must be true, false or a pool object")
    elif isinstance(fake, dict) and fake:
        try:
            pool = ipaddress.ip_network(fake.get("ipPool", "198.18.0.0/15"), strict=True)
            size = fake.get("poolSize", 65535)
            if not _int(size) or not 0 < size < pool.num_addresses:
                raise ValueError()
        except (ValueError, TypeError):
            p.append("output.fakedns: enter a valid CIDR and a positive poolSize smaller than the address pool")
    if dd is not None and not (isinstance(dd, bool) or (isinstance(dd, dict) and isinstance(dd.get("ip", "x"), str)
                                                        and ("ips" not in dd or strings(dd["ips"])))):
        p.append('output.dedicated_dns: must be true, false or {"ips": ["..."], "tag": "..."}')
    dn = raw.get("direct_dns")
    if dn is not None and not (isinstance(dn, bool) or (
            isinstance(dn, dict) and _regex_ok(dn.get("tag_regex", "x")) and ("ips" not in dn or dn["ips"] == [] or strings(dn["ips"]))
            and ("domains" not in dn or (isinstance(dn["domains"], list) and all(strings(x) for x in dn["domains"]))))):
        p.append('output.direct_dns: must be true, false or {"ips": ["..."], "domains": [["..."], ...], "tag_regex": "..."}')
    if "domain_strategy" in raw and not isinstance(raw["domain_strategy"], str):
        p.append("output.domain_strategy: must be a string")
    sp = raw.get("sampling")
    if sp is not None and not (isinstance(sp, dict) and ((_int(sp.get("fixed")) and sp["fixed"] >= 1) or
                                                         (_int(sp.get("members_div")) and sp["members_div"] >= 1))):
        p.append('output.sampling: must be {"fixed": N} or {"members_div": D, "extra": N}')
    pb = raw.get("panel_balancers")
    if pb is not None and not isinstance(pb, dict):
        p.append("output.panel_balancers: must be an object")
    return p


def _regex_ok(v):
    try:
        re.compile(v)
        return isinstance(v, str)
    except (re.error, TypeError):
        return False


def count_members(outbounds, selector):
    n = 0
    for ob in outbounds or []:
        if not isinstance(ob, dict) or ob.get("protocol") in NON_PROXY + ("socks",):
            continue
        tag = str(ob.get("tag", ""))
        if not selector or any(tag.startswith(str(s)) for s in selector):
            n += 1
    return n


def _addr(ob):
    st = ob.get("settings") if isinstance(ob.get("settings"), dict) else {}
    if isinstance(st.get("address"), str):
        return st["address"]
    for k in ("vnext", "servers"):
        v = st.get(k)
        if isinstance(v, list) and v and isinstance(v[0], dict) and isinstance(v[0].get("address"), str):
            return v[0]["address"]
    return ""


def proxy_domains(cfg):
    """Names (not IPs) the proxies of this config connect to: address, and SNI/host when the stream uses TLS."""
    doms = []

    def add(d):
        d = str(d or "").strip().lower().rstrip(".")
        if d and "." in d and ":" not in d and not re.fullmatch(r"[0-9.]+", d) and d not in doms:
            doms.append(d)

    for ob in cfg.get("outbounds") or []:
        if not isinstance(ob, dict) or ob.get("protocol") in NON_PROXY + ("socks",):
            continue
        add(_addr(ob))
        ss = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
        if ss.get("security") == "tls":
            add(dig(ss, "tlsSettings.serverName"))
            add(dig(ss, "xhttpSettings.host"))
    return doms


def _ensure_outbound(cfg, tag, ob):
    obs = cfg.setdefault("outbounds", [])
    if not any(isinstance(o, dict) and o.get("tag") == tag for o in obs):
        obs.append(ob)


def _is_fakedns_server(server):
    return server == "fakedns" or (isinstance(server, dict) and server.get("address") == "fakedns")


def _add_fakedns_server(dns):
    servers = dns.get("servers")
    servers = list(servers) if isinstance(servers, list) else []
    if not any(_is_fakedns_server(s) for s in servers):
        first_generic = next((i for i, s in enumerate(servers)
                              if not isinstance(s, dict) or not s.get("domains")), len(servers))
        servers.insert(first_generic, "fakedns")
    dns["servers"] = servers


def finalize_fakedns(cfg):
    """Keep the FakeDNS pool and resolver together in generated configs."""
    dns = cfg.get("dns")
    pool = cfg.get("fakedns")
    if isinstance(pool, (dict, list)) and pool:
        if not isinstance(dns, dict):
            cfg["dns"] = dns = {}
        _add_fakedns_server(dns)
        return
    servers = dns.get("servers") if isinstance(dns, dict) else None
    if "fakedns" in cfg or not isinstance(servers, list):
        return
    if not any(_is_fakedns_server(s) for s in servers):
        return
    ipv4 = {"ipPool": "198.18.0.0/15", "poolSize": 65535}
    ipv6 = {"ipPool": "2001:2::/48", "poolSize": 65535}
    strategy = dns.get("queryStrategy")
    if strategy == "UseIPv4":
        cfg["fakedns"] = ipv4
    elif strategy == "UseIPv6":
        cfg["fakedns"] = ipv6
    else:
        cfg["fakedns"] = [dict(ipv4, poolSize=32768), dict(ipv6, poolSize=32768)]


def apply_output(cfg, out, ours):
    """`ours` is True for configs built by a group (their balancers and observatory are ours; the panel's are not)."""
    routing = cfg.get("routing") if isinstance(cfg.get("routing"), dict) else {}

    pb = out.get("panel_balancers")
    if pb and not ours:
        few = pb.get("few_max_members", 2)
        for b in routing.get("balancers") or []:
            strat = b.get("strategy") if isinstance(b, dict) else None
            if not (isinstance(strat, dict) and strat.get("type") == "leastLoad"):
                continue
            if not isinstance(strat.get("settings"), dict):
                strat["settings"] = {}
            sett = strat["settings"]
            if pb.get("max_rtt"):
                sett["maxRTT"] = pb["max_rtt"]
            if "expected_few" in pb or "expected_many" in pb:
                n = count_members(cfg.get("outbounds"), b.get("selector"))
                sett["expected"] = pb.get("expected_few", 1) if n <= few else pb.get("expected_many", 2)

    sp = out.get("sampling")
    bo = cfg.get("burstObservatory")
    if sp and ours and isinstance(bo, dict) and isinstance(bo.get("pingConfig"), dict):
        n = count_members(cfg.get("outbounds"), bo.get("subjectSelector"))
        bo["pingConfig"]["sampling"] = sp["fixed"] if sp.get("fixed") else max(1, n // sp["members_div"] + sp.get("extra", 0))

    gd = out.get("dns")
    if isinstance(gd, dict) and gd:  # the admin's own DNS settings: hosts and other keys are merged, servers are placed
        from .engine import deep_merge
        spec = copy.deepcopy(gd)
        at, servers = spec.pop("servers_at", "replace"), spec.pop("servers", None)
        cur = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
        deep_merge(cur, spec)
        if isinstance(servers, list) and servers:
            old = cur.get("servers") if isinstance(cur.get("servers"), list) else []
            cur["servers"] = servers if at == "replace" else servers + old if at == "first" else old + servers
        cfg["dns"] = cur
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else None
    dd = out.get("dedicated_dns")
    dd_tags = []
    if dd and dns is not None:
        doms = proxy_domains(cfg)
        spec = dd if isinstance(dd, dict) else {}
        ips = spec.get("ips") or [spec.get("ip", "8.8.8.8")]
        tag = spec.get("tag", "dedicated-dns")
        # the direct rule is added even for a config with nothing to resolve
        dd_tags = [tag if n == 0 else "%s_%d" % (tag, n) for n in range(len(ips))]
        if doms:
            if not isinstance(dns.get("servers"), list):
                dns["servers"] = []
            dns["servers"][0:0] = [{"address": ip, "domains": doms, "skipFallback": True, "tag": dd_tags[n]}
                                   for n, ip in enumerate(ips)]
    dn = out.get("direct_dns")
    dn_rx = None
    if dn and dns is not None:  # DNS servers inside the country for the country's own names, asked directly
        spec = dn if isinstance(dn, dict) else {}
        dn_rx = re.compile(spec.get("tag_regex", "^domestic-dns"))
        servers = dns.get("servers") if isinstance(dns.get("servers"), list) else []
        have = any(isinstance(x, dict) and isinstance(x.get("tag"), str) and dn_rx.search(x["tag"]) for x in servers)
        ips = spec["ips"] if "ips" in spec else DOMESTIC_IPS
        if ips and not have:  # the panel sent none of its own: add ours (after the dedicated ones)
            sets = spec.get("domains") or DOMESTIC_DOMAINS
            made = [{"address": ip, "domains": list(doms), "finalQuery": True, "skipFallback": True,
                     "tag": "domestic-dns_%d_%d" % (si, ii)} for si, doms in enumerate(sets) for ii, ip in enumerate(ips)]
            at = len(dd_tags) if servers[:len(dd_tags)] and all(
                isinstance(x, dict) and x.get("tag") in dd_tags for x in servers[:len(dd_tags)]) else 0
            servers[at:at] = made
            dns["servers"] = servers

    fake = out.get("fakedns", False)
    use_fake = fake is True or isinstance(fake, dict)
    if use_fake:
        if dns is None:
            cfg["dns"] = dns = {}
        _add_fakedns_server(dns)
        if fake and isinstance(fake, dict):
            cfg["fakedns"] = {"ipPool": fake.get("ipPool", "198.18.0.0/15"), "poolSize": fake.get("poolSize", 65535)}

    rules = routing.get("rules") if isinstance(routing.get("rules"), list) else []
    if out.get("replace_routing"):
        rules = [r for r in rules if isinstance(r, dict) and ("balancerTag" in r or r.get("_keep"))]  # balancer rules and rules a chain made stay
    head = []
    use_dns_out = (use_fake or out.get("dns_out")) and dns is not None and bool(dns.get("servers"))
    if use_dns_out:
        inbound_tags = ["socks"] if not use_fake or out.get("split_inbounds") else [
            i["tag"] for i in cfg.get("inbounds") or [] if isinstance(i, dict) and i.get("tag")]
        if inbound_tags:
            head.append({"type": "field", "inboundTag": inbound_tags, "port": "53", "outboundTag": "dns-out"})
    br = out.get("base_rules")
    if br:
        if dd_tags:
            head.append({"type": "field", "inboundTag": list(dd_tags), "outboundTag": "direct"})
        head += copy.deepcopy(DIRECT_RULES if br is True else br)
    if dn_rx is not None:
        tags = [x["tag"] for x in dns.get("servers") or [] if isinstance(x, dict) and isinstance(x.get("tag"), str) and dn_rx.search(x["tag"])]
        if tags:  # queries of the domestic DNS servers must not go through the proxy
            head.append({"type": "field", "inboundTag": tags, "outboundTag": "direct"})
    if out.get("block_udp_443"):
        rule = {"type": "field", "network": "udp", "port": "443", "outboundTag": "block"}
        doms = out["quic_domains"] if "quic_domains" in out else QUIC_DOMAINS
        if doms:
            rule["domain"] = list(doms)
        head.append(rule)
    if head or out.get("replace_routing"):
        routing["rules"] = head + rules
    if out.get("domain_strategy"):
        routing["domainStrategy"] = out["domain_strategy"]
    if routing:
        cfg["routing"] = routing

    if br or out.get("direct_dns") or out.get("replace_routing") or out.get("block_udp_443"):
        _ensure_outbound(cfg, "direct", {"protocol": "freedom", "tag": "direct"})
    if out.get("block_udp_443"):
        _ensure_outbound(cfg, "block", {"protocol": "blackhole", "tag": "block"})
    if use_dns_out:
        _ensure_outbound(cfg, "dns-out", {"protocol": "dns", "tag": "dns-out"})

    if out.get("split_inbounds"):
        old = [i for i in cfg.get("inbounds") or [] if isinstance(i, dict)]
        port = next((i.get("port") for i in old if i.get("protocol") == "mixed"), None)
        socks = out.get("socks_port") or next((i.get("port") for i in old if i.get("protocol") == "socks"), port or 10808)
        http = out.get("http_port") or next((i.get("port") for i in old if i.get("protocol") == "http"), (port + 1) if isinstance(port, int) else 10809)
        sniffing = copy.deepcopy(SNIFFING)
        if "sniff_override" in out:
            sniffing["destOverride"] = list(out["sniff_override"])
        if "route_only" in out:
            sniffing["routeOnly"] = out["route_only"]
        cfg["inbounds"] = [
            {"listen": "127.0.0.1", "port": socks, "protocol": "socks", "tag": "socks",
             "settings": {"auth": "noauth", "udp": True}, "sniffing": copy.deepcopy(sniffing)},
            {"listen": "127.0.0.1", "port": http, "protocol": "http", "tag": "http",
             "settings": {}, "sniffing": copy.deepcopy(sniffing)},
        ]


    if use_fake:
        for inbound in cfg.get("inbounds") or []:
            if not isinstance(inbound, dict):
                continue
            sniff = inbound.get("sniffing")
            if not isinstance(sniff, dict):
                inbound["sniffing"] = sniff = {}
            overrides = sniff.get("destOverride")
            overrides = list(overrides) if isinstance(overrides, list) else []
            if "fakedns" not in overrides and "fakedns+others" not in overrides:
                overrides.append("fakedns")
            sniff.update(enabled=True, destOverride=overrides, routeOnly=False)


def run(configs, out, params, ours_ids):
    if not out or out.get("enabled", True) is False:
        return
    for c in configs:
        if match(out.get("when"), c):
            apply_output(c, out, id(c) in ours_ids)

#!/usr/bin/env python3
"""Linux nftables egress policy prototype; not a production firewall."""
import argparse
import ipaddress
import json
import subprocess
import sys
from pathlib import Path

TABLE = "no_it_phone_home"

def load_rules(obj):
    if not isinstance(obj, dict) or set(obj) != {"version", "rules"} or obj["version"] != 1 or not isinstance(obj["rules"], list):
        raise ValueError("expected version 1 and rules array")
    result = []
    seen = set()
    for idx, rule in enumerate(obj["rules"]):
        if not isinstance(rule, dict) or set(rule) != {"ip", "protocol", "port", "reason"}:
            raise ValueError(f"rule {idx}: expected ip/protocol/port/reason")
        ip = ipaddress.ip_address(rule["ip"])
        proto, port, reason = rule["protocol"], rule["port"], rule["reason"]
        if proto not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535 or not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"rule {idx}: invalid field")
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
            raise ValueError(f"rule {idx}: invalid external address")
        key = (str(ip), proto, port)
        if key in seen:
            raise ValueError(f"rule {idx}: duplicate")
        seen.add(key)
        result.append((ip, proto, port, reason))
    return result

def load_policy(path):
    return load_rules(json.loads(Path(path).read_text(encoding="utf-8")))

def render_nft(rules):
    lines = [
        f"table inet {TABLE} {{",
        "  chain egress {",
        "    type filter hook output priority -150; policy drop;",
        '    oifname "lo" accept',
    ]
    for ip, proto, port, _reason in rules:
        family = "ip6" if ip.version == 6 else "ip"
        lines.append(f"    {family} daddr {ip} {proto} dport {port} accept")
    lines += [
        '    limit rate 5/second burst 10 packets log prefix "NIPH_OUT_DENY " level warn',
        "    counter drop",
        "  }",
        "  chain forwarded_egress {",
        "    type filter hook forward priority -150; policy drop;",
    ]
    for ip, proto, port, _reason in rules:
        family = "ip6" if ip.version == 6 else "ip"
        lines.append(f"    {family} daddr {ip} {proto} dport {port} accept")
        lines.append(f"    ct state established,related {family} saddr {ip} {proto} sport {port} accept")
    lines += ['    limit rate 5/second burst 10 packets log prefix "NIPH_FWD_DENY " level warn', "    counter drop", "  }", "}"]
    return "\n".join(lines) + "\n"

def decide(rules, ip, proto, port):
    address = ipaddress.ip_address(ip)
    if proto not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid flow")
    for target, protocol, allowed_port, reason in rules:
        if address == target and proto == protocol and port == allowed_port:
            return {"decision": "ALLOW", "reason": reason}
    return {"decision": "DENY", "reason": "not allowlisted"}

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["render", "evaluate", "install", "remove"])
    ap.add_argument("--policy")
    ap.add_argument("--flows")
    ap.add_argument("--ack-lockout", action="store_true")
    args = ap.parse_args(argv)
    if args.command == "remove":
        if not args.ack_lockout:
            ap.error("remove requires --ack-lockout")
        subprocess.run(["nft", "delete", "table", "inet", TABLE], check=True)
        return 0
    if not args.policy:
        ap.error("--policy required")
    rules = load_policy(args.policy)
    if args.command == "render":
        print(render_nft(rules), end="")
    elif args.command == "evaluate":
        if not args.flows:
            ap.error("--flows required")
        with open(args.flows, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if line.strip():
                    try:
                        flow = json.loads(line)
                        if not isinstance(flow, dict) or set(flow) != {"ip", "protocol", "port"}:
                            raise ValueError("expected ip/protocol/port")
                        print(json.dumps({"flow": flow, **decide(rules, flow["ip"], flow["protocol"], flow["port"])}))
                    except (KeyError, TypeError, ValueError) as exc:
                        raise ValueError(f"flow line {n}: {exc}") from exc
    else:
        if not args.ack_lockout:
            ap.error("install requires --ack-lockout; network may disconnect")
        subprocess.run(["nft", "-f", "-"], input=render_nft(rules), text=True, check=True)
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

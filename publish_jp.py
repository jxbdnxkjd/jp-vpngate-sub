#!/usr/bin/env python3
"""Build a Japanese public VPN Gate proxy-provider from the MIT upstream parser.
No private upstream subscription or user credentials are read or stored.
"""
import argparse
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import build_clash as upstream

def candidates(raw):
    for score, speed, sessions, row in upstream.parse_rows(raw, "JP"):
        if row["HostName"].lower().startswith("public-vpn"):
            continue
        try:
            advertised = ipaddress.ip_address(row["IP"])
            cfg = upstream.parse_ovpn(row["OpenVPN_ConfigData_Base64"])
            remote = ipaddress.ip_address(cfg["server"])
        except (ValueError, TypeError, KeyError):
            continue
        if advertised.version != 4 or not advertised.is_global or remote != advertised:
            continue
        if (cfg["proto"] or "") not in ("tcp", "tcp-client", "tcp4", "tcp4-client"):
            continue
        if not (cfg["port"] and 1 <= cfg["port"] <= 65535):
            continue
        if not cfg["ca"] or not all(upstream.safe_token(cfg[k]) for k in ("cipher", "auth")):
            continue
        # CA/cert/key are shared client authentication material intentionally
        # published by the official VPN Gate API, never personal credentials.
        if not re.fullmatch(r"-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----", cfg["ca"]):
            continue
        if bool(cfg["cert"]) != bool(cfg["key"]):
            continue
        yield score, speed, sessions, row, cfg

def build(raw, verdicts=None, maximum=16):
    eligible = list(candidates(raw))
    if verdicts is None:
        verdicts, _, _ = upstream.ip_check([row["IP"] for _, _, _, row, _ in eligible])
    nodes = []
    for _, _, _, row, cfg in eligible:
        flag = verdicts.get(row["IP"])
        # No datacenter, proxy-marked or unknown fallback in this strict pool.
        if not flag or flag.get("hosting") is not False or flag.get("proxy") is not False:
            continue
        p = {"name": upstream.node_name("JP", row),
             "type": "openvpn", "server": str(ipaddress.ip_address(cfg["server"])),
             "port": cfg["port"], "proto": "tcp", "udp": False,
             "username": "vpn", "password": "vpn", "cipher": cfg["cipher"],
             "data-ciphers": [cfg["cipher"]], "data-ciphers-fallback": cfg["cipher"],
             "auth": cfg["auth"], "comp-lzo": "no", "ca": cfg["ca"]}
        for k in ("cert", "key"):
            if cfg[k]:
                p[k] = cfg[k]
        nodes.append(p)
        if len(nodes) >= maximum:
            break
    if not nodes:
        raise RuntimeError("No verified-category Japanese volunteer nodes; retaining last good subscription")
    return nodes

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv")
    parser.add_argument("--output", default="jp-provider.yaml")
    args = parser.parse_args()
    raw = upstream.fetch_csv_text(args.csv)
    nodes = build(raw)
    # JSON is valid YAML 1.2 and safely quotes all untrusted data.
    upstream._atomic_write_text(args.output, json.dumps({"proxies": nodes}, ensure_ascii=False, indent=2) + "\n")
    upstream._atomic_write_text("status.json", json.dumps({"country":"JP","count":len(nodes),"updated_utc":datetime.now(timezone.utc).isoformat(),"classification":"ip-api hosting=false and proxy=false; public relay; not proof of residential ownership or end-to-end liveness"}, indent=2)+"\n")
    print(f"published {len(nodes)} Japanese candidates; phone must test actual connection via existing upstream")

if __name__ == "__main__":
    main()

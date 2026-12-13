"""Build private Xray profiles offline. No network access or installation."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import uuid

ROOT = Path(__file__).resolve().parents[1]


def host(value):
    value = value.strip().lower().removesuffix(".")
    if (len(value) > 253 or "." not in value or value.split(".")[-1].isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                       for part in value.split("."))):
        raise ValueError("Expected a DNS hostname without a scheme, wildcard, path or port")
    return value


def load(name):
    return json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))


def build(domains, reserve=None, port=None):
    if not domains:
        raise ValueError("Provide at least one domain")
    names = ["full:challenges.cloudflare.com"]
    for item in domains:
        kind, sep, value = item.partition(":")
        if not sep:
            kind, value = "domain", item
        if kind not in ("full", "domain"):
            raise ValueError("Only full: and domain: rules are supported")
        names.append(kind + ":" + host(value))
    cfg = load("dual.json" if reserve is not None else "single.json")
    rule, = [r for r in cfg["routing"]["rules"] if "domain" in r]
    rule["domain"] = list(dict.fromkeys(names))
    files = {"00-home.json": cfg}
    if reserve is None:
        if port is not None:
            raise ValueError("--port requires --reserve")
        return files
    endpoint = host(reserve)
    if port is None:
        port = 443
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    server = load("reserve-server.json")
    inbound = server["inbounds"][0]
    out, = [o for o in cfg["outbounds"] if o["tag"] == "reserve"]
    peer = out["settings"]["vnext"][0]
    peer["address"] = out["streamSettings"]["tlsSettings"]["serverName"] = endpoint
    peer["port"] = inbound["port"] = port
    key = str(uuid.uuid4())
    peer["users"][0]["id"] = inbound["settings"]["clients"][0]["id"] = key
    path = "/" + secrets.token_hex(12) + "/"
    for side in (out, inbound):
        side["streamSettings"]["xhttpSettings"]["path"] = path
    files["reserve-server.json"] = server
    return files


def save(dest, files):
    dest = dest.expanduser().resolve()
    if dest == ROOT or ROOT in dest.parents:
        raise ValueError("Choose a new private directory outside this repository")
    dest.mkdir(mode=0o700, exist_ok=False)
    for name, profile in files.items():
        fd = os.open(dest / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(profile, f, indent=2)
            f.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", action="append", required=True, help="Repeat for each domain or full:host")
    parser.add_argument("--reserve", help="DNS name of a NEW independent TLS server")
    parser.add_argument("--port", type=int, help="Reserve TCP port (default 443)")
    parser.add_argument("--out", type=Path, required=True, help="New directory outside the checkout")
    args = parser.parse_args()
    try:
        profiles = build(args.domain, args.reserve, args.port)
        save(args.out, profiles)
    except FileExistsError:
        parser.error("Output already exists. Nothing will be overwritten.")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print("Generated:", ", ".join(profiles))


if __name__ == "__main__":
    main()

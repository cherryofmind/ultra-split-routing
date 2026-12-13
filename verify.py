"""Offline integrity checks for the public examples, Python 3.9+."""
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parent
EX = ROOT / "examples"


def check(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def read(path):
    data = path.read_bytes()
    check(b"\r" not in data and data.endswith(b"\n"), str(path.name) + " needs LF")
    return data.decode("utf-8")


hook = read(EX / "S04homesplit")
fragment = read(EX / "openvpn.fragment")
check("dev homesplit0\n" in fragment and "tun=homesplit0\n" in hook, "TUN name")
for item in ("route-nopull", "route-noexec", "dev-type tun", "down-pre",
             "route-up /opt/etc/init.d/S04homesplit", "down /opt/etc/init.d/S04homesplit"):
    check(item in fragment.splitlines(), item)
check("tab=29741\n" in hook and "mark=0x521000\n" in hook, "routing constants")
server = json.loads(read(EX / "reserve-server.json"))["inbounds"][0]
for name in ("single", "dual"):
    cfg = json.loads(read(EX / (name + ".json")))
    out = {o["tag"]: o for o in cfg["outbounds"]}
    check(len(out) == len(cfg["outbounds"]), "duplicate tag")
    sock = out["primary"]["streamSettings"]["sockopt"]
    check(sock["interface"] == "homesplit0" and sock["mark"] == 0x521000, "socket")
    check(sock["domainStrategy"] == "UseIPv4", "IPv4")
    check({i["tag"]: i["port"] for i in cfg["inbounds"]} ==
          {"redirect": 1181, "tproxy": 1181, "force-proxy-redirect": 1191,
           "force-proxy-tproxy": 1191}, "Hybrid inputs")
    rules = cfg["routing"]["rules"]
    check(rules[-1]["outboundTag"] == "direct", "default")
    check("full:challenges.cloudflare.com" in rules[2]["domain"], "diagnostic host")
    if name == "single":
        check(set(out) == {"direct", "primary"}, "single outbounds")
        check(all(r["outboundTag"] == "primary" for r in rules[1:3]), "single route")
        continue
    bal = cfg["routing"]["balancers"][0]
    check(all(r["balancerTag"] == bal["tag"] for r in rules[1:3]), "dual route")
    check(bal["selector"] == cfg["observatory"]["subjectSelector"] == ["primary"]
          and bal["fallbackTag"] == "reserve", "fallback")
    res = out["reserve"]
    peer = res["settings"]["vnext"][0]
    stream = res["streamSettings"]
    check(peer["port"] == server["port"], "port")
    check(peer["address"] == stream["tlsSettings"]["serverName"] == "backup.example.com", "TLS name")
    check(not stream["tlsSettings"].get("allowInsecure"), "TLS validation")
    check(stream["xhttpSettings"] == server["streamSettings"]["xhttpSettings"], "XHTTP")
    check(peer["users"][0]["id"] == server["settings"]["clients"][0]["id"]
          == "00000000-0000-4000-8000-000000000000", "public UUID placeholder")

for doc in ROOT.glob("*.md"):
    body = read(doc)
    check(body.count("```") % 2 == 0, doc.name + " fenced blocks")
    for url in re.findall(r"\]\(([^)]+)\)", body):
        if not url.startswith(("https://", "#")):
            check((ROOT / url.split("#")[0]).is_file(), "missing " + url)
print("OK: public templates, routing, fallback, local links. No network tests performed.")

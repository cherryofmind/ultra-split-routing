import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import uuid
from tools import render as r


class Render(unittest.TestCase):
    def test_single(self):
        files = r.build(["domain:Example.org", "domain:example.org", "full:cdn.example.org"])
        self.assertEqual(set(files), {"00-home.json"})
        rules = files["00-home.json"]["routing"]["rules"]
        self.assertEqual(rules[2]["domain"], ["full:challenges.cloudflare.com",
                                              "domain:example.org", "full:cdn.example.org"])
        self.assertEqual(rules[2]["outboundTag"], "primary")
        self.assertEqual(rules[-1]["outboundTag"], "direct")

    def test_dual(self):
        def make():
            return r.build(["sample.test"], "reserve.test", 8443)
        files = make()
        server = files["reserve-server.json"]["inbounds"][0]
        cfg = files["00-home.json"]
        out = next(o for o in cfg["outbounds"] if o["tag"] == "reserve")
        peer = out["settings"]["vnext"][0]
        key = peer["users"][0]["id"]
        self.assertEqual(uuid.UUID(key).version, 4)
        self.assertEqual(server["settings"]["clients"][0]["id"], key)
        self.assertEqual(server["port"], 8443)
        self.assertEqual(peer["port"], 8443)
        self.assertEqual(peer["address"], "reserve.test")
        self.assertEqual(out["streamSettings"]["tlsSettings"]["serverName"], "reserve.test")
        self.assertEqual(server["streamSettings"]["xhttpSettings"], out["streamSettings"]["xhttpSettings"])
        self.assertNotIn(key, json.dumps(make()))
        self.assertNotIn("backup.example.com", json.dumps(files))
        self.assertEqual(cfg["routing"]["balancers"][0]["fallbackTag"], "reserve")

    def test_invalid(self):
        for value in ["", "http://example.org", "x.test:8080", "a..b", "*.test", "127.0.0.1",
                      "test", "-a.test", "regexp:.*", "a.test/path"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                r.build([value])
        for args in [([],), (["a.test"], None, 8080), (["a.test"], "bad", 443),
                     (["a.test"], "b.test", 65536), (["a.test"], "b.test", 0)]:
            with self.assertRaises(ValueError):
                r.build(*args)

    def test_private_write(self):
        with TemporaryDirectory() as directory:
            dest = Path(directory) / "private"
            files = r.build(["demo.test"])
            r.save(dest, files)
            path = dest / "00-home.json"
            self.assertEqual(json.loads(path.read_bytes()), files[path.name])
            if os.name != "nt":
                self.assertEqual(path.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                r.save(dest, files)
        with self.assertRaises(ValueError):
            r.save(r.ROOT / "generated", files)

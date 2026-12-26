"""Minimal read-only TAXII 2.1 server and client (localhost, for the demo).

Implements discovery, API root, collections and objects with match[type].
Not a conformant production server: no paging, no write, no TLS.
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MEDIA = "application/taxii+json;version=2.1"
COLLECTION = "3f2b8a52-7d0e-4c0f-9d7e-0c5f5f1f6b21"


class Server:
    def __init__(self, bundle: dict, port=0):
        self.token = secrets.token_urlsafe(16)
        outer, objects = self, bundle["objects"]

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, body):
                raw = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", MEDIA)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {outer.token}".encode()):
                    return self.reply(401, {"title": "Unauthorized", "http_status": "401"})
                u = urllib.parse.urlparse(self.path)
                col = {"id": COLLECTION, "title": "Bank ransomware intelligence", "can_read": True, "can_write": False, "media_types": ["application/stix+json;version=2.1"]}
                base = f"/api/collections/{COLLECTION}/"
                if u.path == "/taxii2/":
                    return self.reply(200, {"title": "AEGIS-KG TAXII", "api_roots": [outer.url + "/api/"]})
                if u.path == "/api/":
                    return self.reply(200, {"title": "AEGIS-KG", "versions": [MEDIA], "max_content_length": 10485760})
                if u.path == "/api/collections/":
                    return self.reply(200, {"collections": [col]})
                if u.path == base:
                    return self.reply(200, col)
                if u.path == base + "objects/":
                    want = urllib.parse.parse_qs(u.query).get("match[type]")
                    want = set(want[0].split(",")) if want else None
                    return self.reply(200, {"more": False, "objects": [o for o in objects if not want or o["type"] in want]})
                self.reply(404, {"title": "Not found", "http_status": "404"})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"

    def __enter__(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


def get(url: str, token: str) -> dict:
    req = urllib.request.Request(url, headers={"Accept": MEDIA, "Authorization": f"Bearer {token}"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # never send localhost through a proxy
    with opener.open(req, timeout=5) as r:
        return json.load(r)


def pull(root: str, token: str, types: str | None = None) -> dict:
    api = get(root + "/taxii2/", token)["api_roots"][0]
    cid = get(api + "collections/", token)["collections"][0]["id"]
    q = "?" + urllib.parse.urlencode({"match[type]": types}) if types else ""
    return {"type": "bundle", "objects": get(f"{api}collections/{cid}/objects/{q}", token)["objects"]}

#!/usr/bin/env python3
"""Run the ATECC608B provisioning web action from hp-PC (SUR-57).

  python3 tools/fk_chip_provision.py status      # chip state, no changes
  python3 tools/fk_chip_provision.py dry-run     # checks only: web secret vs blob, config compare
  python3 tools/fk_chip_provision.py lock        # the real, irreversible run (asks for typed confirmation)

Before dry-run / lock: unlock the FIDO PIN on the device display (the action refuses otherwise).
The admin password is asked interactively and never stored. The web secret is read from
/home/hp/home/keys/fidokey/atecc_web_secret.bin and never printed. HTTPS only.
"""
import getpass
import os
import http.cookiejar
import json
import ssl
import sys
import urllib.request

HOST = os.environ.get("FK_HOST", "192.168.0.188")
SECRET = "/home/hp/home/keys/fidokey/atecc_web_secret.bin"
CONFIRM = "LOCK ATECC FOREVER"


def opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # self-signed panel certificate, LAN only
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
                                       urllib.request.HTTPCookieProcessor(jar))


def call(op, path, body=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("https://" + HOST + path, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json"})
    with op.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "status"
    if mode not in ("status", "dry-run", "lock"):
        raise SystemExit(__doc__)
    op = opener()
    user = input("admin user: ")
    pw = getpass.getpass("admin password: ")
    r = call(op, "/api/login", {"user": user, "pass": pw})
    pw = None
    if not r.get("ok"):
        raise SystemExit("login failed: %s" % r.get("error"))
    st = call(op, "/api/chip/status")
    print("chip status:", json.dumps(st.get("chip"), indent=1))
    if mode == "status":
        return
    with open(SECRET, "rb") as f:
        hexsecret = f.read().hex()
    body = {"dry_run": mode != "lock", "web_secret": hexsecret}
    if mode == "lock":
        print("\nThis LOCKS the ATECC608B config and data zones FOREVER (see the runbook).")
        if input('Type "%s" to continue: ' % CONFIRM) != CONFIRM:
            raise SystemExit("aborted, nothing sent")
        body["confirm"] = CONFIRM
    r = call(op, "/api/chip/provision", body, timeout=120)
    hexsecret = None
    print("result:", json.dumps(r, indent=1))


if __name__ == "__main__":
    main()

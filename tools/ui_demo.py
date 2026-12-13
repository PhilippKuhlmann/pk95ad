"""Demo of the web interface with fixture data, for screenshots and the UI tests – never part of the image.

    PK95_UI_PASSWORD=<a password for the demo> python3 tools/ui_demo.py [port]

Serves the real interface (pk95ad/ui.py) on 127.0.0.1 with an API router that answers from the fixtures below
(the shapes of docs/api.md, example values only). Writes are accepted and echoed but change nothing.

Passkeys (with the Python module webauthn): PK95_UI_URL defaults to https://ad.example.com and the data directory
is a temporary one with two example passkeys ("MacBook", "iPhone") for /account. Signing in with a passkey cannot
work on 127.0.0.1 (the browser only answers for the relying party ad.example.com).
"""

from __future__ import annotations

import copy
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pk95ad import VERSION, gpsettings, httpapi, passkeys, ui  # noqa: E402
from pk95ad.httpapi import Response, Router  # noqa: E402

REALM = "ad.muster.example"
NOW = int(time.time() * 1000)
DAY = 86400 * 1000
ID = "{id:[0-9a-fA-F-]{36}}"


def gid(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


OUS = {
    "id": gid(1), "name": REALM, "dn": "DC=ad,DC=muster,DC=example", "type": "domain", "description": "", "path": "",
    "parent_id": "", "protected": True, "block_inheritance": False, "children": [
        {"id": gid(2), "name": "Builtin", "type": "builtin", "path": "Builtin", "description": "", "protected": True,
         "block_inheritance": False, "children": []},
        {"id": gid(3), "name": "Computers", "type": "container", "path": "Computers", "description": "Standardcontainer für Computer",
         "protected": True, "block_inheritance": False, "children": []},
        {"id": gid(4), "name": "Domain Controllers", "type": "ou", "path": "Domain Controllers", "description": "",
         "protected": True, "block_inheritance": False, "children": []},
        {"id": gid(5), "name": "Firma", "type": "ou", "path": "Firma", "description": "Alle Mitarbeiter und Rechner",
         "protected": False, "block_inheritance": False, "children": [
             {"id": gid(6), "name": "Buchhaltung", "type": "ou", "path": "Firma/Buchhaltung", "description": "",
              "protected": False, "block_inheritance": False, "children": []},
             {"id": gid(7), "name": "Vertrieb", "type": "ou", "path": "Firma/Vertrieb", "description": "Außendienst und Innendienst",
              "protected": False, "block_inheritance": True, "children": []},
             {"id": gid(8), "name": "Rechner", "type": "ou", "path": "Firma/Rechner", "description": "Arbeitsplätze und Notebooks",
              "protected": False, "block_inheritance": False, "children": []},
         ]},
        {"id": gid(9), "name": "Users", "type": "container", "path": "Users", "description": "Standardcontainer für Benutzer",
         "protected": True, "block_inheritance": False, "children": []},
    ]}


def user(n, username, given, surname, ou, ou_path, **extra):
    display = f"{given} {surname}".strip() or username
    u = {"id": gid(100 + n), "username": username, "upn": f"{username}@{REALM}", "display_name": display,
         "given_name": given, "surname": surname, "email": f"{username}@muster.example" if given else "",
         "description": "", "ou_id": ou, "ou_path": ou_path, "enabled": True, "locked": False,
         "must_change_password": False, "password_never_expires": False, "expires_at": 0,
         "last_logon": NOW - n * 3 * 3600 * 1000, "builtin": False, "protected": False}
    u.update(extra)
    return u


USERS = [
    user(1, "Administrator", "", "", gid(9), "Users", display_name="Administrator", builtin=True, protected=True,
         password_never_expires=True, description="Vordefiniertes Konto für die Verwaltung"),
    user(2, "a.becker", "Anna", "Becker", gid(6), "Firma/Buchhaltung"),
    user(3, "j.fischer", "Jonas", "Fischer", gid(7), "Firma/Vertrieb", locked=True),
    user(4, "l.hoffmann", "Lena", "Hoffmann", gid(7), "Firma/Vertrieb", must_change_password=True, last_logon=0),
    user(5, "m.muster", "Max", "Muster", gid(5), "Firma"),
    user(6, "s.wagner", "Sophie", "Wagner", gid(7), "Firma/Vertrieb", expires_at=NOW + 40 * DAY),
    user(7, "t.weber", "Tim", "Weber", gid(6), "Firma/Buchhaltung", enabled=False),
    user(8, "Guest", "", "", gid(9), "Users", display_name="Guest", builtin=True, protected=True, enabled=False,
         last_logon=0, description="Vordefiniertes Konto für Gastzugriff"),
]


def group(n, name, typ, scope, ou, ou_path, members, description="", builtin=False):
    return {"id": gid(200 + n), "name": name, "description": description, "email": "", "type": typ, "scope": scope,
            "ou_id": ou, "ou_path": ou_path, "member_count": members, "sid": f"S-1-5-21-1111111111-2222222222-3333333333-{1100 + n}",
            "builtin": builtin, "protected": builtin}


GROUPS = [
    group(1, "Buchhaltung", "security", "global", gid(6), "Firma/Buchhaltung", 2, "Zugriff auf die Finanzordner"),
    group(2, "Domain Admins", "security", "global", gid(9), "Users", 1, "Administratoren der Domäne", True),
    group(3, "Domain Users", "security", "global", gid(9), "Users", 8, "Alle Domänenbenutzer", True),
    group(4, "Drucker Büro", "security", "domain_local", gid(5), "Firma", 5),
    group(5, "Newsletter", "distribution", "universal", gid(5), "Firma", 4, "Verteiler für Rundmails"),
    group(6, "Remotedesktop Vertrieb", "security", "global", gid(7), "Firma/Vertrieb", 3),
    group(7, "Vertrieb", "security", "global", gid(7), "Firma/Vertrieb", 3, "Außendienst und Innendienst"),
    group(8, "Administrators", "security", "builtin_local", gid(2), "Builtin", 3, "Vollzugriff auf den Computer", True),
]

COMPUTERS = [
    {"id": gid(301), "name": "DC1", "dns_hostname": f"dc1.{REALM}", "os": "Samba", "os_version": "4.22.3-Debian",
     "description": "", "enabled": True, "is_dc": True, "ou_id": gid(4), "ou_path": "Domain Controllers",
     "last_logon": NOW - 3600 * 1000, "created_at": NOW - 60 * DAY},
    {"id": gid(302), "name": "PC-BUCH-01", "dns_hostname": f"pc-buch-01.{REALM}", "os": "Windows 11 Pro",
     "os_version": "10.0 (26100)", "description": "Empfang", "enabled": True, "is_dc": False, "ou_id": gid(8),
     "ou_path": "Firma/Rechner", "last_logon": NOW - 5 * 3600 * 1000, "created_at": NOW - 40 * DAY},
    {"id": gid(303), "name": "NB-VERTRIEB-02", "dns_hostname": f"nb-vertrieb-02.{REALM}", "os": "Windows 11 Pro",
     "os_version": "10.0 (26100)", "description": "", "enabled": True, "is_dc": False, "ou_id": gid(8),
     "ou_path": "Firma/Rechner", "last_logon": NOW - 2 * DAY, "created_at": NOW - 21 * DAY},
    {"id": gid(304), "name": "NB-VERTRIEB-03", "dns_hostname": f"nb-vertrieb-03.{REALM}", "os": "Windows 10 Pro",
     "os_version": "10.0 (19045)", "description": "Ersatzgerät", "enabled": False, "is_dc": False, "ou_id": gid(3),
     "ou_path": "Computers", "last_logon": NOW - 30 * DAY, "created_at": NOW - 90 * DAY},
]


def link(target, name, typ, path, order=1, enabled=True, enforced=False):
    return {"target_id": target, "target_name": name, "target_type": typ, "target_path": path,
            "enabled": enabled, "enforced": enforced, "order": order}


def gpo(n, name, links, builtin=False, status="enabled", counts=None, changed=0):
    guid = f"{{{gid(400 + n).upper()}}}"
    counts = counts or {}
    return {"id": gid(400 + n), "guid": guid, "name": name, "status": status, "builtin": builtin,
            "created_at": NOW - 60 * DAY, "changed_at": changed or NOW - n * DAY, "version": {"computer": 3, "user": 2},
            "links": links, "sysvol_ok": True, "drive_count": counts.get("drives", 0),
            "preference_counts": {"drives": 0, "local_groups": 0, "printers": 0, "shortcuts": 0, **counts}}


GPOS = [
    gpo(1, "Bildschirmsperre", [link(gid(5), "Firma", "ou", "Firma")], changed=NOW - 2 * 3600 * 1000),
    gpo(2, "Default Domain Controllers Policy", [link(gid(4), "Domain Controllers", "ou", "Domain Controllers")], builtin=True),
    gpo(3, "Default Domain Policy", [link(gid(1), REALM, "domain", "", enforced=True)], builtin=True),
    gpo(4, "Laufwerke und Drucker", [link(gid(5), "Firma", "ou", "Firma", order=2), link(gid(7), "Vertrieb", "ou", "Firma/Vertrieb")],
        counts={"drives": 2, "printers": 1, "shortcuts": 1}),
    gpo(5, "Remotedesktop für Admins", [link(gid(8), "Rechner", "ou", "Firma/Rechner", enabled=False)], counts={"local_groups": 1}),
    gpo(6, "Windows Update", [], status="user_disabled"),
]

SETTINGS = {
    gid(401): {"screen_lock_minutes": 10, "deny_cmd": True, "deny_registry_tools": True},
    gid(403): {"firewall_enabled": True, "defender_realtime": True, "autorun_off": True, "llmnr_off": True,
               "windows_update_mode": "auto", "windows_update_hour": 3, "telemetry_level": 1},
    gid(404): {"logon_scripts": [{"path": "logon.bat", "parameters": ""}], "wallpaper_style": "fill"},
    gid(405): {"rdp_allow": True, "rdp_require_nla": True},
    gid(406): {"windows_update_mode": "download", "windows_update_day": 0, "windows_update_hour": 4},
}

PREFS = {
    (gid(404), "drives"): [
        {"uid": "{6F1A2C3D-4B5E-4F60-8A9B-0C1D2E3F4A5B}", "letter": "S", "first_available": False,
         "path": "\\\\files.muster.example\\Shared", "label": "Gemeinsam", "action": "update", "reconnect": True,
         "visibility": "unchanged", "target": None, "changed_at": NOW - DAY, "readonly": False, "warning": ""},
        {"uid": "{7A2B3C4D-5E6F-4071-8293-A4B5C6D7E8F9}", "letter": "V", "first_available": False,
         "path": "\\\\files.muster.example\\Vertrieb", "label": "Vertrieb", "action": "update", "reconnect": True,
         "visibility": "unchanged", "target": {"group_id": gid(207), "group_name": "Vertrieb", "not": False},
         "changed_at": NOW - DAY, "readonly": False, "warning": ""},
    ],
    (gid(404), "printers"): [
        {"uid": "{8B3C4D5E-6F70-4182-93A4-B5C6D7E8F9A0}", "path": "\\\\print.muster.example\\Buero", "action": "update",
         "default": True, "target": None, "changed_at": NOW - DAY, "readonly": False, "warning": ""},
    ],
    (gid(404), "shortcuts"): [
        {"uid": "{9C4D5E6F-7081-4293-A4B5-C6D7E8F9A0B1}", "name": "Intranet", "target_type": "url",
         "target_path": "https://intranet.muster.example", "location": "desktop", "arguments": "", "icon_path": "",
         "icon_index": 0, "action": "update", "target": None, "changed_at": NOW - DAY, "readonly": False, "warning": ""},
    ],
    (gid(405), "local-groups"): [
        {"uid": "{AD5E6F70-8192-43A4-B5C6-D7E8F9A0B1C2}", "group": "remote_desktop_users",
         "members": [{"id": gid(206), "name": "MUSTER\\Remotedesktop Vertrieb", "kind": "group", "action": "add"}],
         "remove_other_users": False, "remove_other_groups": False, "target": None, "changed_at": NOW - DAY,
         "readonly": False, "warning": ""},
    ],
}

INHERITANCE = {
    gid(1): [("Default Domain Policy", gid(1), REALM, True)],
    gid(5): [("Default Domain Policy", gid(1), REALM, True), ("Bildschirmsperre", gid(5), "Firma", False),
             ("Laufwerke und Drucker", gid(5), "Firma", False)],
    gid(7): [("Default Domain Policy", gid(1), REALM, True), ("Laufwerke und Drucker", gid(7), "Vertrieb", False)],
}

ZONES = [
    {"name": REALM, "partition": "domain", "reverse": False, "record_count": 9, "system": False},
    {"name": f"_msdcs.{REALM}", "partition": "forest", "reverse": False, "record_count": 6, "system": True},
]


def rec(n, name, typ, value, ttl=900, system=False, dynamic=False, **extra):
    r = {"id": f"{n:016x}", "zone": REALM, "name": name, "type": typ, "value": value, "ttl": ttl, "priority": 0,
         "weight": 0, "port": 0, "dynamic": dynamic, "system": system}
    r.update(extra)
    return r


RECORDS = [
    rec(1, REALM, "SOA", f"dc1.{REALM} hostmaster.{REALM} 42 900 600 86400 3600", 3600, True),
    rec(2, REALM, "NS", f"dc1.{REALM}", 900, True),
    rec(3, REALM, "A", "192.0.2.10", 900, True),
    rec(4, f"_ldap._tcp.{REALM}", "SRV", f"dc1.{REALM}", 900, True, priority=0, weight=100, port=389),
    rec(5, f"_kerberos._tcp.{REALM}", "SRV", f"dc1.{REALM}", 900, True, priority=0, weight=100, port=88),
    rec(6, f"dc1.{REALM}", "A", "192.0.2.10", 900, True),
    rec(7, f"files.{REALM}", "A", "192.0.2.20"),
    rec(8, f"intranet.{REALM}", "CNAME", f"files.{REALM}"),
    rec(9, f"pc-buch-01.{REALM}", "A", "192.0.2.51", 1200, dynamic=True),
]

SCRIPTS = [
    {"name": "logon.bat", "size": 214, "changed_at": NOW - 3 * DAY,
     "content": "@echo off\r\nrem Anmeldeskript der Domäne\r\nnet time \\\\dc1 /set /yes\r\n"},
    {"name": "drucker.ps1", "size": 1830, "changed_at": NOW - 9 * DAY,
     "content": "# Drucker für den Vertrieb\r\nAdd-Printer -ConnectionName \\\\print.muster.example\\Buero\r\n"},
]

DOMAIN = {
    "realm": REALM, "kerberos_realm": REALM.upper(), "netbios_domain": "MUSTER", "base_dn": "DC=ad,DC=muster,DC=example",
    "sid": "S-1-5-21-1111111111-2222222222-3333333333", "dc": {"hostname": "dc1", "fqdn": f"dc1.{REALM}", "ip": "192.0.2.10"},
    "domain_level": "2008_R2", "forest_level": "2008_R2", "samba_version": "4.22.3-Debian",
    "fsmo": {k: "dc1" for k in ("schema", "naming", "pdc", "rid", "infrastructure", "domain_dns", "forest_dns")},
    "upn_suffixes": [REALM], "counts": {"users": len(USERS), "groups": 52, "computers": len(COMPUTERS), "ous": 5, "gpos": len(GPOS)},
    "dns_forwarder": "127.0.0.1", "dns_port": 5300,
    "idmap": {"xid_range": [20000, 59999], "rfc2307_range": [10000, 19999], "next_xid": 20123, "allocated": 42, "ok": True, "message": ""},
    "resolver": {"ok": True, "nameserver": "127.0.0.1", "message": ""}, "warnings": [],
}

POLICY = {"min_length": 8, "history_length": 24, "max_age_days": 0, "min_age_days": 0, "complexity": True,
          "lockout_threshold": 5, "lockout_duration_minutes": 30, "lockout_window_minutes": 30}


def time_info() -> dict:
    serving = {"running": True, "available": True, "message": ""}
    return {"now": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()), "servers": ["ntp1.example.com", "ntp2.example.com"],
            "sources": [
                {"address": "198.51.100.11", "name": "ntp1.example.com", "stratum": 2, "reachable": True, "selected": True,
                 "offset_ms": 1.8, "last_rx_s": 33},
                {"address": "198.51.100.12", "name": "ntp2.example.com", "stratum": 2, "reachable": True, "selected": False,
                 "offset_ms": -0.6, "last_rx_s": 71}],
            "synchronized": True, "offset_ms": 1.8, "source": "ntp1.example.com", "status": "ok", "message": "", "serving": serving}


def status() -> dict:
    return {"version": VERSION, "core_mode": False, "state": "ready", "started_at": NOW - DAY,
            "samba": {"state": "running", "pid": 41, "since": NOW - DAY, "restarts": 0, "last_exit": "",
                      "services": {"ldap": True, "kerberos": True, "smb": True, "dns": True}},
            "ntp": {"running": True, "available": True, "message": "", "time": {"status": "ok"}},
            "domain": {"realm": REALM, "netbios_domain": "MUSTER", "hostname": "dc1", "host_ip": "192.0.2.10"}}


def _find(tree, wanted):
    if tree["id"] == wanted:
        return tree
    for child in tree.get("children", []):
        hit = _find(child, wanted)
        if hit:
            return hit
    return None


def _ou_ids_below(ou_id):
    node = _find(OUS, ou_id)
    out = []

    def walk(n):
        out.append(n["id"])
        for c in n.get("children", []):
            walk(c)
    if node:
        walk(node)
    return out


def _filtered(items, req, fields):
    q = req.q("search").lower()
    ou = req.q("ou_id")
    out = [i for i in items if not q or any(q in str(i.get(f, "")).lower() for f in fields)]
    if ou:
        ids = _ou_ids_below(ou) if req.flag("recursive") else [ou]
        out = [i for i in out if i["ou_id"] in ids]
    for key in ("type", "scope"):
        if req.q(key):
            out = [i for i in out if i[key] == req.q(key)]
    return {"items": out, "total": len(out)}


def _user_details(u):
    d = dict(u)
    d.update({"dn": f"CN={u['display_name']},OU=Vertrieb,OU=Firma,DC=ad,DC=muster,DC=example",
              "sid": f"S-1-5-21-1111111111-2222222222-3333333333-{1000 + int(u['id'][-3:])}",
              "created_at": NOW - 50 * DAY, "changed_at": NOW - DAY, "password_last_set": NOW - 20 * DAY,
              "bad_password_count": 0, "locked_at": 0, "profile_path": "", "home_directory": "", "home_drive": "",
              "script_path": "logon.bat", "primary_group": {"id": gid(203), "name": "Domain Users"},
              "groups": [{"id": gid(207), "name": "Vertrieb", "scope": "global", "type": "security", "builtin": False}]})
    return d


def _gpo_details(g):
    d = copy.deepcopy(g)
    values = SETTINGS.get(g["id"], {})
    d["settings"] = {item["key"]: values.get(item["key"]) for item in gpsettings.CATALOG}
    d["other_settings"] = {"computer": 0, "user": 0, "extensions": []}
    return d


def build_router() -> Router:
    r = Router()

    def one(items, key="id"):
        def handler(req):
            for i in items:
                if i[key] == req.params["id"]:
                    return i
            return Response(404, {"error": "Nicht gefunden."})
        return handler

    def echo(req):
        if req.method == "DELETE":
            return Response(204)
        body = req.json()
        return Response(200, body if body else {})

    r.add("GET", "/core/health", lambda req: {"ok": True, "version": VERSION, "state": "ready"}, auth=False)
    r.add("GET", "/api/setup", lambda req: {"state": "ready", "error": "", "started_at": NOW - DAY, "finished_at": NOW - DAY,
                                            "log": [], "defaults": {"hostname": "dc1", "host_ips": ["192.0.2.10"],
                                                                    "dns_forwarder": "127.0.0.1"},
                                            "domain": status()["domain"]})
    r.add("GET", "/api/status", lambda req: status())
    r.add("GET", "/api/domain", lambda req: {**DOMAIN, "ntp": {"running": True, "available": True, "message": "",
                                                                "time": {"status": "ok"}}})
    r.add("GET", "/api/time", lambda req: time_info())
    r.add("PUT", "/api/time", lambda req: {**time_info(), "servers": req.json().get("servers", [])})
    r.add("GET", "/api/domain/password-policy", lambda req: POLICY)
    r.add("GET", "/api/domain/dbcheck", lambda req: {"running": False, "ok": True, "errors": 0, "fix": False,
                                                     "started_at": NOW - 8 * 3600 * 1000, "finished_at": NOW - 8 * 3600 * 1000 + 4000,
                                                     "output": "Checked 3712 objects (0 errors)"})
    r.add("GET", "/api/ous", lambda req: OUS)
    r.add("GET", f"/api/ous/{ID}/gpo-inheritance", lambda req: {
        "block_inheritance": bool((_find(OUS, req.params["id"]) or {}).get("block_inheritance")),
        "items": [{"precedence": n + 1, "gpo_id": "", "name": name, "from_id": fid, "from_name": fname,
                   "enforced": enforced, "enabled": True}
                  for n, (name, fid, fname, enforced) in enumerate(INHERITANCE.get(req.params["id"], []))]})
    r.add("GET", "/api/users", lambda req: _filtered(USERS, req, ["username", "display_name", "email", "upn"]))
    r.add("GET", f"/api/users/{ID}", lambda req: _user_details(one(USERS)(req)) if isinstance(one(USERS)(req), dict)
          else one(USERS)(req))
    r.add("GET", "/api/groups", lambda req: _filtered(GROUPS, req, ["name", "description"]))
    r.add("GET", f"/api/groups/{ID}", lambda req: {**one(GROUPS)(req), "dn": "CN=Vertrieb,OU=Vertrieb,OU=Firma,DC=ad,DC=muster,DC=example",
                                                   "members": [{"id": gid(103), "name": "Jonas Fischer", "kind": "user", "builtin": False, "username": "j.fischer"},
                                                               {"id": gid(106), "name": "Sophie Wagner", "kind": "user", "builtin": False, "username": "s.wagner"}],
                                                   "member_of": [{"id": gid(204), "name": "Drucker Büro"}],
                                                   "effective_users": [{"id": gid(103), "name": "Jonas Fischer", "username": "j.fischer"}]})
    r.add("GET", "/api/computers", lambda req: _filtered(COMPUTERS, req, ["name", "dns_hostname", "description"]))
    r.add("GET", f"/api/computers/{ID}", lambda req: {**one(COMPUTERS)(req), "dn": "CN=PC,OU=Rechner,OU=Firma,DC=ad,DC=muster,DC=example",
                                                      "sid": "S-1-5-21-1111111111-2222222222-3333333333-1201",
                                                      "groups": [{"id": gid(220), "name": "Domain Computers"}]})
    r.add("POST", "/api/computers/odj", lambda req: {"odj": "not-in-the-demo"}, session=False)
    r.add("GET", "/api/dns/zones", lambda req: ZONES)
    r.add("GET", "/api/dns/zones/{zone:[A-Za-z0-9._-]+}/records", lambda req: [
        x for x in RECORDS if req.params["zone"] == REALM and (not req.q("type") or x["type"] == req.q("type"))
        and (not req.q("q") or req.q("q").lower() in (x["name"] + " " + x["value"]).lower())])
    r.add("GET", "/api/gpos", lambda req: GPOS)
    r.add("GET", "/api/gpos/catalog", lambda req: gpsettings.CATALOG)
    r.add("GET", f"/api/gpos/{ID}", lambda req: _gpo_details(one(GPOS)(req)) if isinstance(one(GPOS)(req), dict) else one(GPOS)(req))
    for endpoint in ("drives", "local-groups", "printers", "shortcuts"):
        r.add("GET", f"/api/gpos/{ID}/{endpoint}", lambda req, e=endpoint: {"items": PREFS.get((req.params["id"], e), [])})
        r.add("PUT", f"/api/gpos/{ID}/{endpoint}", lambda req: {"items": req.json().get("items", []), "version": {"computer": 4, "user": 3}})
    r.add("GET", "/api/scripts", lambda req: [{k: s[k] for k in ("name", "size", "changed_at")} for s in SCRIPTS])
    r.add("GET", "/api/scripts/{name:[A-Za-z0-9._-]+}", lambda req: next(
        (s for s in SCRIPTS if s["name"] == req.params["name"]), Response(404, {"error": "Nicht gefunden."})))
    # every write: accepted, echoed, nothing changes
    for method in ("POST", "PUT", "DELETE"):
        r.add(method, "/api/{rest:.+}", echo)
    return r


# Example passkeys of /account (AAGUID of Apple Passwords, see pk95ad/aaguids.py); no real key material.
EXAMPLE_PASSKEYS = [
    ("MacBook", "fbfc3007-154e-4ecc-8c0b-6e020557d7bd", 41 * 86400, 2 * 3600),
    ("iPhone", "fbfc3007-154e-4ecc-8c0b-6e020557d7bd", 6 * 86400, 0),
]


def seed_passkeys(store: passkeys.PasskeyStore) -> None:
    now = int(time.time())
    for n, (name, aaguid, age, used_ago) in enumerate(EXAMPLE_PASSKEYS, 1):
        store.add({"id": passkeys.b64url(bytes([n]) * 16), "public_key": "", "sign_count": 0,
                   "transports": ["hybrid", "internal"], "aaguid": aaguid, "name": name, "created_at": now - age,
                   "last_used_at": now - used_ago if used_ago else 0})


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8390
    env = dict(os.environ)
    env.setdefault("PK95_UI_URL", "https://ad.example.com")
    data = tempfile.TemporaryDirectory(prefix="pk95ad-demo-")
    web = ui.from_env(env, VERSION, data.name)
    if web is None:
        print("PK95_UI_PASSWORD fehlt", file=sys.stderr)
        return 2
    if web.passkeys is not None:
        seed_passkeys(web.passkeys.store)
    server = httpapi.serve("127.0.0.1", port, build_router(), "", False, web)
    print(f"PK95 AD UI demo on http://127.0.0.1:{port}/ (user {web.credentials.user})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

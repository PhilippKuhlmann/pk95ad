"""Demo mode (PK95_DEMO=1): the whole app against a fake domain, for the PK95 website and for screenshots.

Nothing real: no Samba is provisioned or started, no chrony, no DNS or NTP query, no event to Core, no outgoing
connection of any kind. Backend is the in-memory domain below, filled with the sample data of PK95 Core's demo
(demodata.py) at every start, in a temporary directory, never in the data volume (PK95AD_DATA_DIR, /var/lib/samba,
/etc/samba stay untouched).

Read-only for visitors: every request that is not GET answers 403 {"error": "In der Demo nicht möglich."}, except
those in ALLOWED_WRITES. The lock sits in front of the handlers, in the HTTP server (Router.locked) for the API and
in Ui.handle for the paths of the interface, so a new route is locked without doing anything.

The routes are those of routes.py with the same request and answer shapes, validation and German messages. Where
the real code is pure it is reused as it is: validate, gpsettings (curated settings over registry.pol entries),
drives and gpp (Group Policy Preferences XML), gplink (link order and inheritance), dnszone's record checks,
ntptime's evaluation and sysvol's NETLOGON scripts (in the temporary directory).

The write handlers below are therefore never reached in the demo; the tests of the interface use them as a backend
without Samba (router().writes = None). Setting a password, the setup and the offline domain join (exports a machine
password) answer 403 even then. More: docs/design.md → Demo mode.
"""

from __future__ import annotations

import copy
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
from types import SimpleNamespace

from . import demodata as d
from . import dnszone, drives, gplink, gpp, gpsettings, ntptime, sysvol, ui, validate
from .app import manifest
from .directory import PP_RULES
from .errors import DEMO_LOCKED, ApiError, Fields, conflict, forbidden, invalid, not_found
from .gpo import STATUS_FLAGS
from .httpapi import Response, Router

log = logging.getLogger("pk95ad.demo")

USER = "demo"
PASSWORD = "pk95-demo-2026"

ID = "{id:[0-9a-fA-F-]{36}}"
MAX_ITEMS = 2000
DBCHECK_SECONDS = 3.0
TICK = 30.0
DAILY_AT = (3, 30)
CONTAINER_TYPES = ("domain", "ou", "container", "builtin")


# The only requests other than GET that the demo answers (method, path template). Everything else is locked.
ALLOWED_WRITES = frozenset({
    ("POST", "/login"),   # signs in: creates the visitor's own session, nothing else (the login limit stays on)
    ("POST", "/logout"),  # ends the visitor's own session
})


def locked(_req=None):
    raise ApiError(403, DEMO_LOCKED)


def _cf(s) -> str:
    return str(s or "").casefold()


class Demo:
    """The fake domain. One lock around every request (the HTTP server is threaded)."""

    def __init__(self, root: str, version: str, clock=time.time):
        self.root = root
        self.version = version
        self.clock = clock
        self.lock = threading.RLock()
        self.started = int(clock())
        # sysvol.py reads and writes the NETLOGON scripts below <samba_dir>/sysvol/<realm>/scripts
        self.cfg = SimpleNamespace(samba_dir=os.path.join(root, "samba"))
        self.settings = {"dns_forwarder": "127.0.0.1", "ntp_servers": list(d.NTP_SERVERS)}
        self.policy = dict(d.PASSWORD_POLICY)
        self.dbcheck = {"running": False, "fix": False, "started_at": 0, "finished_at": 0, "ok": True,
                        "errors": 0, "output": d.DBCHECK_OUTPUT}
        start = d.last_dbcheck(clock())
        self.dbcheck.update(started_at=start, finished_at=start + 14200)
        self._stop = threading.Event()
        self._dbcheck_day = time.strftime("%Y-%m-%d", time.localtime(clock()))
        self._seed()
        self._objects = self._count()

    def _count(self) -> int:
        return len(self.users) + len(self.groups) + len(self.computers) + len(self.containers)

    # --- time ----------------------------------------------------------------------------------------------

    def now_ms(self) -> int:
        return int(self.clock() * 1000)

    def ago(self, seconds: int) -> int:
        return (self.started - seconds) * 1000

    # --- the sample data -----------------------------------------------------------------------------------

    def _seed(self) -> None:
        now = self.started
        self.containers: dict[str, dict] = {}
        for path, (typ, desc, block) in d.OUS.items():
            name = d.REALM if path == "" else path.rsplit("/", 1)[-1]
            parent = "" if path == "" else d.ou_id(path.rsplit("/", 1)[0] if "/" in path else "")
            self.containers[d.ou_id(path)] = {"id": d.ou_id(path), "name": name, "type": typ, "description": desc,
                                              "parent_id": parent, "block": block, "links": []}
        by_path = {self.path(cid): cid for cid in self.containers}
        self.users: dict[str, dict] = {}
        for u in d.users(now):
            u["parent_id"] = by_path[u.pop("ou_path")]
            self.users[u["id"]] = u
        self.groups: dict[str, dict] = {}
        for g in d.groups():
            g["parent_id"] = by_path[g.pop("ou_path")]
            g["members"] = []
            self.groups[g["id"]] = g
        self.computers: dict[str, dict] = {}
        for c in d.computers(now):
            c["parent_id"] = by_path[c.pop("ou_path")]
            self.computers[c["id"]] = c
        for name, refs in d.members().items():
            group = self.groups[d.group_id(name)]
            for ref in refs:
                kind, member = ref.split(":", 1)
                group["members"].append(d.user_id(member) if kind == "u" else d.group_id(member))
        self.next_rid = 1 + max(o["rid"] for o in [*self.users.values(), *self.groups.values(),
                                                    *self.computers.values()])

        self.gpos: dict[str, dict] = {}
        links: dict[str, list] = {}
        for g in d.gpos(now):
            entries, scripts, _settings, _changed = gpsettings.apply({}, {}, g["settings"], d.REALM)
            self.gpos[g["id"]] = {
                "id": g["id"], "name": g["name"], "status": g["status"], "created_at": g["created_at"],
                "changed_at": g["changed_at"], "version": dict(g["version"]), "entries": entries,
                "scripts": scripts, "prefs": {}, "other": g["other"]}
            for path, order, enforced, enabled in g["links"]:
                links.setdefault(by_path[path], []).append((order, g["id"], gplink.opts(enabled, enforced)))
            self._seed_prefs(self.gpos[g["id"]], g["prefs"])
        for cid, items in links.items():  # gPLink: the last entry has link order 1
            self.containers[cid]["links"] = [gplink.Link(self._link_dn(gid), opts)
                                             for _order, gid, opts in sorted(items, reverse=True)]

        self.zones = {}
        for zone, rows in d.dns_records().items():
            msdcs = zone.startswith("_msdcs.")
            self.zones[zone] = {"partition": "forest" if msdcs else "domain", "system": msdcs, "records": [
                {"name": name.lower(), "type": t, "value": value, "ttl": ttl, "priority": prio, "weight": weight,
                 "port": port, "dynamic": dynamic}
                for name, t, value, ttl, prio, weight, port, dynamic in rows]}

        folder = sysvol.scripts_dir(self.cfg, d.REALM)
        os.makedirs(folder, exist_ok=True)
        for s in d.scripts(now):
            path = os.path.join(folder, s["name"])
            with open(path, "wb") as fh:
                fh.write(s["content"].encode("utf-8"))
            os.utime(path, (s["changed_at"] / 1000, s["changed_at"] / 1000))

    def _seed_prefs(self, gpo: dict, prefs: dict) -> None:
        """Preference items of the sample data through the real drives/gpp code, then Core's uid and age."""
        ctx = self._context()
        for kind, items in prefs.items():
            body = []
            for it in items:
                item = {k: v for k, v in it.items() if k not in ("uid", "changed_at", "target")}
                if kind == "local-groups":
                    item["members"] = [{"id": d.group_id(name), "action": "add"} for name in it["members"]]
                if it.get("target"):
                    item["target"] = {"group_id": d.group_id(it["target"]["group"]), "not": it["target"]["not"]}
                body.append(item)
            if kind == "drives":
                root, _ = drives.apply(drives.parse(b""), body, self._group_by_id)
                elems = drives.items(root)
            else:
                root, _ = gpp.apply(gpp.KINDS[kind], gpp.parse(gpp.KINDS[kind], b""), body, ctx)
                elems = gpp.items(root)
            for elem, it in zip(elems, items):
                elem.set("uid", it["uid"])
                elem.set("changed", time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(it["changed_at"] / 1000)))
            gpo["prefs"][kind] = root

    # --- directory helpers ---------------------------------------------------------------------------------

    def root_id(self) -> str:
        return d.ou_id("")

    def path(self, cid: str) -> str:
        parts = []
        while cid and self.containers[cid]["type"] != "domain":
            c = self.containers[cid]
            parts.append(c["name"])
            cid = c["parent_id"]
        return "/".join(reversed(parts))

    def dn(self, cid: str) -> str:
        out = []
        while cid and self.containers[cid]["type"] != "domain":
            c = self.containers[cid]
            out.append(("OU=" if c["type"] == "ou" else "CN=") + c["name"])
            cid = c["parent_id"]
        return ",".join(out + [d.BASE_DN])

    def chain(self, cid: str) -> list[str]:
        """Container ids from the domain down to cid."""
        out = []
        while cid:
            out.append(cid)
            cid = self.containers[cid]["parent_id"]
        return list(reversed(out))

    def below(self, cid: str) -> set[str]:
        """cid and every container below it."""
        out, todo = set(), [cid]
        while todo:
            c = todo.pop()
            out.add(c)
            todo += [x for x, v in self.containers.items() if v["parent_id"] == c]
        return out

    def kind(self, oid: str) -> str | None:
        if oid in self.containers:
            return self.containers[oid]["type"]
        for kind, store in (("user", self.users), ("group", self.groups), ("computer", self.computers)):
            if oid in store:
                return kind
        return None

    def obj(self, oid: str) -> dict:
        for store in (self.containers, self.users, self.groups, self.computers):
            if oid in store:
                return store[oid]
        raise KeyError(oid)

    @staticmethod
    def sam(kind: str, o: dict) -> str:
        return {"user": o.get("username"), "group": o.get("name"), "computer": o.get("name", "") + "$"}.get(kind, "")

    @staticmethod
    def cn(kind: str, o: dict) -> str:
        return o["display_name"] if kind == "user" else o["name"]

    def objects(self):
        for kind, store in (("user", self.users), ("group", self.groups), ("computer", self.computers)):
            for o in store.values():
                yield kind, o

    def find(self, oid, store: dict, what: str) -> dict:
        g = validate.guid(oid)
        if not g or g not in store:
            raise not_found(f"{what} nicht gefunden.")
        return store[g]

    def container_of_id(self, oid, field: str, kinds=("domain", "ou", "container")) -> str:
        g = validate.guid(oid) if isinstance(oid, str) else None
        if not g or g not in self.containers:
            raise invalid({field: "Diese Organisationseinheit gibt es nicht."})
        if self.containers[g]["type"] not in kinds:
            raise invalid({field: "Hier können keine Objekte liegen."})
        return g

    def name_taken(self, parent: str, name: str, exclude: str | None = None) -> bool:
        """An object with this CN in the container (the DN would exist)."""
        return any(o["parent_id"] == parent and _cf(self.cn(k, o)) == _cf(name) and o["id"] != exclude
                   for k, o in self.objects())

    def sam_taken(self, name: str, exclude: str | None = None) -> bool:
        return any(_cf(self.sam(k, o)) == _cf(name) and o["id"] != exclude for k, o in self.objects())

    def domain_sid_rid(self, sid: str) -> int | None:
        prefix = d.DOMAIN_SID + "-"
        return int(sid[len(prefix):]) if sid.startswith(prefix) else None

    def sid(self, kind: str, o: dict) -> str:
        return o["sid"] if kind == "group" else f"{d.DOMAIN_SID}-{o['rid']}"

    def primary_rid(self, kind: str, o: dict) -> int | None:
        if kind == "user":
            return o["primary_rid"]
        if kind == "computer":
            return 516 if o["is_dc"] else 515
        return None

    def group_by_rid(self, rid) -> dict | None:
        return next((g for g in self.groups.values() if g["sid"] == f"{d.DOMAIN_SID}-{rid}"), None)

    def member_of(self, oid: str) -> list[dict]:
        return [g for g in self.groups.values() if oid in g["members"]]

    def groups_brief(self, oid: str) -> list[dict]:
        out = [{"id": g["id"], "name": g["name"], "scope": g["scope"], "type": g["type"], "builtin": g["builtin"]}
               for g in self.member_of(oid)]
        out.sort(key=lambda x: x["name"].casefold())
        return out

    def primary_members(self, g: dict) -> list[tuple[str, dict]]:
        rid = self.domain_sid_rid(g["sid"])
        if rid is None:
            return []
        return [(k, o) for k, o in self.objects() if self.primary_rid(k, o) == rid]

    def in_chain(self, gid: str) -> set[str]:
        """Every group gid is a (nested) member of."""
        out, todo = set(), [gid]
        while todo:
            for g in self.member_of(todo.pop()):
                if g["id"] not in out:
                    out.add(g["id"])
                    todo.append(g["id"])
        return out

    def forget(self, oid: str) -> None:
        for g in self.groups.values():
            if oid in g["members"]:
                g["members"].remove(oid)

    def new_rid(self) -> int:
        self.next_rid += 1
        return self.next_rid - 1

    def scope(self, q) -> set[str] | None:
        """Containers an object may lie in for ou_id/recursive, None = all."""
        ou = q.q("ou_id")
        if not ou:
            return None
        g = validate.guid(ou)
        if not g or g not in self.containers:
            raise not_found("Organisationseinheit nicht gefunden.")
        return self.below(g) if q.flag("recursive") else {g}

    @staticmethod
    def matches(q, values) -> bool:
        term = (q.q("search") or "").strip().casefold()
        return not term or any(term in _cf(v) for v in values)

    # --- JSON shapes (accounts.py, directory.py, gpo.py) ---------------------------------------------------

    def user_json(self, u: dict, details: bool = False) -> dict:
        builtin = u["rid"] < 1000
        out = {k: u[k] for k in ("id", "username", "upn", "display_name", "given_name", "surname", "email",
                                 "description")}
        out.update({"ou_id": u["parent_id"], "ou_path": self.path(u["parent_id"]), "enabled": u["enabled"],
                    "locked": u["locked"], "must_change_password": u["must_change_password"],
                    "password_never_expires": u["password_never_expires"], "expires_at": u["expires_at"],
                    "last_logon": u["last_logon"], "builtin": builtin, "protected": builtin})
        if details:
            primary = self.group_by_rid(u["primary_rid"])
            out.update({
                "dn": f"CN={u['display_name']},{self.dn(u['parent_id'])}", "sid": self.sid("user", u),
                "created_at": u["created_at"], "changed_at": u["changed_at"],
                "password_last_set": u["password_last_set"], "bad_password_count": u["bad_password_count"],
                "locked_at": u["locked_at"] if u["locked"] else 0,
                **{k: u[k] for k in ("profile_path", "home_directory", "home_drive", "script_path")},
                "primary_group": {"id": primary["id"], "name": primary["name"]} if primary else None,
                "groups": self.groups_brief(u["id"]),
            })
        return out

    def member_json(self, kind: str, o: dict) -> dict:
        builtin = (kind == "user" and o["rid"] < 1000) or (kind == "group" and o["builtin"])
        return {"id": o["id"], "name": self.sam(kind, o), "username": self.sam(kind, o), "kind": kind,
                "builtin": builtin}

    def group_json(self, g: dict, details: bool = False) -> dict:
        primary = self.primary_members(g)
        out = {k: g[k] for k in ("id", "name", "description", "email", "type", "scope")}
        out.update({"ou_id": g["parent_id"], "ou_path": self.path(g["parent_id"]),
                    "member_count": len(g["members"]) + len(primary), "sid": g["sid"], "builtin": g["builtin"],
                    "protected": g["builtin"]})
        if details:
            members = [self.member_json(self.kind(m), self.obj(m)) for m in g["members"]]
            members += [{**self.member_json(k, o), "primary": True} for k, o in primary]
            members.sort(key=lambda x: x["name"].casefold())
            chain = {g["id"]} | {x for x in self.groups if g["id"] in self.in_chain(x)}
            effective = {u["id"]: u for u in self.users.values() if chain & {x["id"] for x in self.member_of(u["id"])}}
            effective.update({o["id"]: o for k, o in primary if k == "user"})
            out.update({
                "dn": f"CN={g['name']},{self.dn(g['parent_id'])}", "sid": g["sid"], "members": members,
                "member_of": [{"id": x["id"], "name": x["name"]} for x in self.groups_brief(g["id"])],
                "effective_users": sorted(({"id": u["id"], "name": u["display_name"], "username": u["username"]}
                                           for u in effective.values()),
                                          key=lambda x: x["name"].casefold())[:MAX_ITEMS],
            })
        return out

    def computer_json(self, c: dict, details: bool = False) -> dict:
        out = {k: c[k] for k in ("id", "name", "dns_hostname", "os", "os_version", "description", "enabled",
                                 "is_dc")}
        out.update({"ou_id": c["parent_id"], "ou_path": self.path(c["parent_id"]), "last_logon": c["last_logon"],
                    "created_at": c["created_at"]})
        if details:
            out.update({"dn": f"CN={c['name']},{self.dn(c['parent_id'])}", "sid": self.sid("computer", c),
                        "groups": [{"id": g["id"], "name": g["name"]} for g in self.groups_brief(c["id"])]})
        return out

    def node(self, cid: str) -> dict:
        c = self.containers[cid]
        parent = c["parent_id"]
        protected = c["type"] in ("domain", "container", "builtin") or (
            c["type"] == "ou" and parent == self.root_id() and c["name"].lower() == "domain controllers")
        return {"id": cid, "name": c["name"], "dn": self.dn(cid), "type": c["type"], "description": c["description"],
                "path": self.path(cid), "parent_id": parent, "protected": protected,
                "block_inheritance": c["block"], "children": []}

    def tree(self, cid: str | None = None) -> dict:
        n = self.node(cid or self.root_id())
        kids = [x for x, v in self.containers.items() if v["parent_id"] == n["id"]]
        n["children"] = sorted((self.tree(x) for x in kids), key=lambda c: c["name"].casefold())
        return n

    # --- users ---------------------------------------------------------------------------------------------

    def users_list(self, q) -> dict:
        where = self.scope(q)
        items = [self.user_json(u) for u in self.users.values()
                 if (where is None or u["parent_id"] in where)
                 and self.matches(q, (u["username"], u["display_name"], u["email"], u["upn"]))]
        if not q.flag("all"):
            items = [u for u in items if u["username"].lower() != "krbtgt"]
        items.sort(key=lambda u: (u["display_name"] or u["username"]).casefold())
        return {"items": items[:MAX_ITEMS], "total": len(items)}

    def _expires(self, value, f: Fields) -> int:
        if value is None or value == 0:
            return 0
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            f.add("expires_at", "Bitte 0 (nie) oder einen Zeitpunkt in Millisekunden angeben.")
            return 0
        if value <= self.now_ms():
            f.add("expires_at", "Das Ablaufdatum muss in der Zukunft liegen.")
        return value

    def _user_fields(self, body: dict, f: Fields, create: bool, current: dict | None = None) -> dict:
        """accounts._user_fields over the fake directory."""
        v: dict = {}
        if create or "username" in body:
            v["username"], err = validate.sam_account_name(body.get("username"))
            f.add("username", err)
        for key in ("given_name", "surname"):
            if create or key in body:
                v[key], err = validate.optional_text(body.get(key), 64)
                f.add(key, err)
        if create or "display_name" in body:
            dn_value = body.get("display_name")
            if create and not (isinstance(dn_value, str) and dn_value.strip()):
                dn_value = " ".join(x for x in (v.get("given_name"), v.get("surname")) if x) or v.get("username", "")
            if isinstance(dn_value, str):
                dn_value = dn_value.strip()
            v["display_name"], err = validate.object_name(dn_value, max_len=64, what="Anzeigenamen")
            f.add("display_name", err)
        if create or "upn" in body:
            upn = validate.text(body.get("upn"))
            if not upn and create:
                upn = f"{v.get('username', '')}@{d.REALM}"
            if upn:
                name, _, suffix = upn.rpartition("@")
                if not name or not suffix or re.search(r'[\s"/\\\[\]:;|=,+*?<>@]', name):
                    f.add("upn", "Bitte name@domäne angeben.")
                elif suffix.lower() != d.REALM:
                    f.add("upn", f"Unbekanntes UPN-Suffix. Erlaubt: {d.REALM}.")
                upn = f"{name}@{suffix.lower()}"
            v["upn"] = upn
        if create or "email" in body:
            v["email"], err = validate.email(body.get("email"))
            f.add("email", err)
        if create or "description" in body:
            v["description"], err = validate.optional_text(body.get("description"), 1024)
            f.add("description", err)
        for key in ("profile_path", "home_directory"):
            if create or key in body:
                v[key], err = validate.unc_path(body.get(key))
                f.add(key, err)
        if create or "home_drive" in body:
            v["home_drive"], err = validate.home_drive(body.get("home_drive"))
            f.add("home_drive", err)
        if create or "script_path" in body:
            v["script_path"], err = validate.script_path(body.get("script_path"))
            f.add("script_path", err)
        for key, default in (("enabled", True), ("must_change_password", False), ("password_never_expires", False)):
            if key in body:
                v[key], err = validate.boolean(body.get(key))
                f.add(key, err)
            elif create:
                v[key] = default
        if create or "expires_at" in body:
            v["expires_at"] = self._expires(body.get("expires_at"), f)
        drive = v.get("home_drive", current["home_drive"] if current else "")
        home = v.get("home_directory", current["home_directory"] if current else "")
        if drive and not home:
            f.add("home_drive", "Nur zusammen mit einem Basisordner.")
        return v

    def _check_unique(self, v: dict, f: Fields, exclude: str | None = None) -> None:
        if v.get("username") and self.sam_taken(v["username"], exclude):
            f.add("username", "Diesen Anmeldenamen gibt es schon (Benutzer, Gruppe oder Computer).")
        if v.get("upn") and any(_cf(u["upn"]) == _cf(v["upn"]) and u["id"] != exclude for u in self.users.values()):
            f.add("upn", "Diesen UPN gibt es schon.")

    def _resolve_groups(self, ids, field: str, f: Fields) -> list[dict]:
        out = []
        if ids is None:
            return out
        if not isinstance(ids, list):
            f.add(field, "Bitte eine Liste von Gruppen angeben.")
            return out
        for i, gid in enumerate(ids):
            g = validate.guid(gid) if isinstance(gid, str) else None
            kind = self.kind(g) if g else None
            if kind is None:
                f.add(f"{field}.{i}", "Gruppe nicht gefunden.")
            elif kind != "group":
                f.add(f"{field}.{i}", "Das ist keine Gruppe.")
            else:
                out.append(self.groups[g])
        return out

    def user_create(self, body: dict) -> dict:
        f = Fields()
        v = self._user_fields(body, f, create=True)
        # The initial password is checked like the real API asks for it, and then dropped: the fake domain has
        # no passwords, nothing stores or uses it.
        password = body.get("password")
        if not isinstance(password, str) or not password:
            f.add("password", "Bitte ein Kennwort angeben.")
        parent = self.containers[d.ou_id("Users")]["id"]
        if body.get("ou_id"):
            try:
                parent = self.container_of_id(body["ou_id"], "ou_id")
            except ApiError as exc:
                f.update(exc.fields or {})
        groups = self._resolve_groups(body.get("group_ids"), "group_ids", f)
        f.raise_if_any()
        self._check_unique(v, f)
        if self.name_taken(parent, v["display_name"]):
            f.add("display_name", "In dieser Organisationseinheit gibt es schon ein Objekt mit diesem Namen.")
        f.raise_if_any()
        now = self.now_ms()
        u = {"id": str(uuid.uuid4()), "rid": self.new_rid(), "parent_id": parent, "locked": False, "last_logon": 0,
             "created_at": now, "changed_at": now, "password_last_set": 0 if v["must_change_password"] else now,
             "bad_password_count": 0, "locked_at": 0, "primary_rid": 513}
        u.update({k: v.get(k, "") for k in ("username", "given_name", "surname", "display_name", "upn", "email",
                                             "description", "profile_path", "home_directory", "home_drive",
                                             "script_path")})
        u.update({k: v[k] for k in ("enabled", "must_change_password", "password_never_expires", "expires_at")})
        self.users[u["id"]] = u
        for g in groups:
            if u["id"] not in g["members"]:
                g["members"].append(u["id"])
        return self.user_json(u, details=True)

    def user_update(self, oid: str, body: dict) -> dict:
        u = self.find(oid, self.users, "Benutzer")
        if u["rid"] == 502:
            raise forbidden("Das Konto krbtgt kann nicht geändert werden.")
        f = Fields()
        allowed = {"given_name", "surname", "display_name", "upn", "email", "description", "profile_path",
                   "home_directory", "home_drive", "script_path", "username", "enabled", "must_change_password",
                   "password_never_expires", "expires_at"}
        for key in body:
            if key not in allowed:
                f.add(key, "Dieses Feld kann hier nicht geändert werden.")
        f.raise_if_any()
        v = self._user_fields(body, f, create=False, current=u)
        f.raise_if_any()
        if u["rid"] < 1000:
            if ("username" in v and v["username"] != u["username"]) or (
                    "display_name" in v and v["display_name"] != u["display_name"]):
                raise forbidden("Integrierte Konten können nicht umbenannt werden.")
            if u["rid"] == 500 and v.get("enabled") is False:
                raise forbidden("Das Konto Administrator kann nicht deaktiviert werden.")
        self._check_unique({k: v[k] for k in ("username", "upn") if k in v and v[k] != u.get(k)}, f, u["id"])
        if ("display_name" in v and v["display_name"] != u["display_name"]
                and self.name_taken(u["parent_id"], v["display_name"], u["id"])):
            f.add("display_name", "In dieser Organisationseinheit gibt es schon ein Objekt mit diesem Namen.")
        if "upn" in v and not v["upn"]:
            f.add("upn", "Bitte einen UPN angeben.")
        f.raise_if_any()
        if "must_change_password" in v and v["must_change_password"] != u["must_change_password"]:
            u["password_last_set"] = 0 if v["must_change_password"] else self.now_ms()
        u.update(v)
        u["changed_at"] = self.now_ms()
        return self.user_json(u, details=True)

    def user_delete(self, oid: str) -> None:
        u = self.find(oid, self.users, "Benutzer")
        if u["rid"] < 1000:
            raise forbidden("Integrierte Konten können nicht gelöscht werden.")
        del self.users[u["id"]]
        self.forget(u["id"])

    def user_unlock(self, oid: str) -> None:
        u = self.find(oid, self.users, "Benutzer")
        u.update(locked=False, locked_at=0, bad_password_count=0, changed_at=self.now_ms())

    def user_set_groups(self, oid: str, body: dict) -> dict:
        u = self.find(oid, self.users, "Benutzer")
        if u["rid"] == 502:
            raise forbidden("Das Konto krbtgt kann nicht geändert werden.")
        f = Fields()
        if not isinstance(body.get("group_ids"), list):
            f.add("group_ids", "Bitte eine Liste von Gruppen angeben.")
        groups = self._resolve_groups(body.get("group_ids"), "group_ids", f)
        f.raise_if_any()
        primary = f"{d.DOMAIN_SID}-{u['primary_rid']}"
        wanted = {g["id"] for g in groups if g["sid"] != primary}
        for g in self.groups.values():
            if g["id"] in wanted and u["id"] not in g["members"]:
                g["members"].append(u["id"])
            elif g["id"] not in wanted and u["id"] in g["members"]:
                g["members"].remove(u["id"])
        return {"groups": self.groups_brief(u["id"])}

    # --- groups --------------------------------------------------------------------------------------------

    def groups_list(self, q) -> dict:
        where = self.scope(q)
        items = [self.group_json(g) for g in self.groups.values()
                 if (where is None or g["parent_id"] in where)
                 and self.matches(q, (g["name"], g["description"], g["email"]))]
        for key in ("type", "scope"):
            if q.q(key):
                items = [g for g in items if g[key] == q.q(key)]
        items.sort(key=lambda g: g["name"].casefold())
        return {"items": items[:MAX_ITEMS], "total": len(items)}

    @staticmethod
    def _type_scope(body: dict, f: Fields, cur_type="security", cur_scope="global"):
        typ = body.get("type", cur_type)
        scope = body.get("scope", cur_scope)
        if typ not in ("security", "distribution"):
            f.add("type", "Erlaubt: security, distribution.")
        if scope not in ("global", "domain_local", "universal"):
            f.add("scope", "Erlaubt: global, domain_local, universal.")
        return typ, scope

    def _set_members(self, g: dict, ids) -> None:
        f = Fields()
        if not isinstance(ids, list):
            f.add("member_ids", "Bitte eine Liste von Mitgliedern angeben.")
            f.raise_if_any()
        rid = self.domain_sid_rid(g["sid"])
        targets: list[str] = []
        for i, mid in enumerate(ids):
            m = validate.guid(mid) if isinstance(mid, str) else None
            kind = self.kind(m) if m else None
            if kind is None:
                f.add(f"member_ids.{i}", "Objekt nicht gefunden.")
                continue
            o = self.obj(m)
            if rid is not None and self.primary_rid(kind, o) == rid:
                continue  # member through its primary group: never a direct member
            if kind not in ("user", "group", "computer"):
                f.add(f"member_ids.{i}", "Nur Benutzer, Gruppen und Computer können Mitglied sein.")
                continue
            if kind == "group":
                if m == g["id"]:
                    f.add(f"member_ids.{i}", "Eine Gruppe kann nicht Mitglied von sich selbst sein.")
                    continue
                if m in self.in_chain(g["id"]):
                    f.add(f"member_ids.{i}", "Das würde eine Schleife ergeben.")
                    continue
            if m not in targets:
                targets.append(m)
        f.raise_if_any()
        g["members"] = [m for m in g["members"] if m in targets] + [m for m in targets if m not in g["members"]]

    def group_create(self, body: dict) -> dict:
        f = Fields()
        name, err = validate.sam_account_name(body.get("name"), max_len=64)
        f.add("name", err)
        desc, err = validate.optional_text(body.get("description"), 1024)
        f.add("description", err)
        mail, err = validate.email(body.get("email"))
        f.add("email", err)
        typ, scope = self._type_scope(body, f)
        parent = d.ou_id("Users")
        if body.get("ou_id"):
            try:
                parent = self.container_of_id(body["ou_id"], "ou_id")
            except ApiError as exc:
                f.update(exc.fields or {})
        f.raise_if_any()
        if self.sam_taken(name):
            f.add("name", "Diesen Namen gibt es schon (Benutzer, Gruppe oder Computer).")
        if self.name_taken(parent, name):
            f.add("name", "In dieser Organisationseinheit gibt es schon ein Objekt mit diesem Namen.")
        f.raise_if_any()
        rid = self.new_rid()
        g = {"id": str(uuid.uuid4()), "name": name, "description": desc, "email": mail, "type": typ, "scope": scope,
             "parent_id": parent, "rid": rid, "sid": f"{d.DOMAIN_SID}-{rid}", "builtin": False, "members": []}
        self.groups[g["id"]] = g
        if body.get("member_ids"):
            try:
                self._set_members(g, body.get("member_ids"))
            except ApiError:
                del self.groups[g["id"]]  # one transaction in the real API
                raise
        return self.group_json(g, details=True)

    def group_update(self, oid: str, body: dict) -> dict:
        g = self.find(oid, self.groups, "Gruppe")
        f = Fields()
        for key in body:
            if key not in ("name", "description", "email", "type", "scope"):
                f.add(key, "Dieses Feld kann hier nicht geändert werden.")
        f.raise_if_any()
        changes = {}
        if "description" in body:
            changes["description"], err = validate.optional_text(body.get("description"), 1024)
            f.add("description", err)
        if "email" in body:
            changes["email"], err = validate.email(body.get("email"))
            f.add("email", err)
        if "name" in body and body["name"] != g["name"]:
            if g["builtin"]:
                raise forbidden("Integrierte Gruppen können nicht umbenannt werden.")
            name, err = validate.sam_account_name(body.get("name"), max_len=64)
            f.add("name", err)
            if not err and self.sam_taken(name, g["id"]):
                f.add("name", "Diesen Namen gibt es schon (Benutzer, Gruppe oder Computer).")
            if not err and self.name_taken(g["parent_id"], name, g["id"]):
                f.add("name", "In dieser Organisationseinheit gibt es schon ein Objekt mit diesem Namen.")
            changes["name"] = name
        if ("type" in body and body["type"] != g["type"]) or ("scope" in body and body["scope"] != g["scope"]):
            if g["builtin"]:
                raise forbidden("Typ und Bereich integrierter Gruppen können nicht geändert werden.")
            changes["type"], changes["scope"] = self._type_scope(body, f, g["type"], g["scope"])
        f.raise_if_any()
        g.update(changes)
        return self.group_json(g, details=True)

    def group_set_members(self, oid: str, body: dict) -> dict:
        g = self.find(oid, self.groups, "Gruppe")
        self._set_members(g, body.get("member_ids"))
        return self.group_json(g, details=True)

    def group_delete(self, oid: str) -> None:
        g = self.find(oid, self.groups, "Gruppe")
        if g["builtin"]:
            raise forbidden("Integrierte Gruppen können nicht gelöscht werden.")
        del self.groups[g["id"]]
        self.forget(g["id"])

    # --- computers -----------------------------------------------------------------------------------------

    def computers_list(self, q) -> dict:
        where = self.scope(q)
        items = [self.computer_json(c) for c in self.computers.values()
                 if (where is None or c["parent_id"] in where)
                 and self.matches(q, (c["name"], c["dns_hostname"], c["description"]))]
        items.sort(key=lambda c: c["name"].casefold())
        return {"items": items[:MAX_ITEMS], "total": len(items)}

    def computer_update(self, oid: str, body: dict) -> dict:
        c = self.find(oid, self.computers, "Computer")
        f = Fields()
        changes = {}
        for key in body:
            if key not in ("description", "enabled"):
                f.add(key, "Dieses Feld kann hier nicht geändert werden.")
        if "description" in body:
            changes["description"], err = validate.optional_text(body.get("description"), 1024)
            f.add("description", err)
        if "enabled" in body:
            enabled, err = validate.boolean(body.get("enabled"))
            f.add("enabled", err)
            if not err:
                if c["is_dc"] and not enabled:
                    raise forbidden("Domänencontroller können nicht deaktiviert werden.")
                changes["enabled"] = enabled
        f.raise_if_any()
        c.update(changes)
        return self.computer_json(c, details=True)

    def computer_delete(self, oid: str) -> None:
        c = self.find(oid, self.computers, "Computer")
        if c["is_dc"]:
            raise forbidden("Domänencontroller können nicht gelöscht werden.")
        del self.computers[c["id"]]
        self.forget(c["id"])

    # --- OUs -----------------------------------------------------------------------------------------------

    def ou_get(self, oid: str) -> dict:
        g = validate.guid(oid)
        if not g or g not in self.containers:
            raise not_found("Organisationseinheit nicht gefunden.")
        return self.containers[g]

    def ou_create(self, body: dict) -> dict:
        f = Fields()
        name, err = validate.object_name(body.get("name"), what="Namen")
        f.add("name", err)
        desc, err = validate.optional_text(body.get("description"), 1024)
        f.add("description", err)
        parent = self.root_id()
        if body.get("parent_id"):
            try:
                parent = self.container_of_id(body["parent_id"], "parent_id", kinds=("domain", "ou"))
            except ApiError as exc:
                f.update(exc.fields or {"parent_id": exc.message})
        f.raise_if_any()
        if any(c["parent_id"] == parent and c["type"] == "ou" and _cf(c["name"]) == _cf(name)
               for c in self.containers.values()):
            raise invalid({"name": "Es gibt hier schon eine Organisationseinheit mit diesem Namen."})
        cid = str(uuid.uuid4())
        self.containers[cid] = {"id": cid, "name": name, "type": "ou", "description": desc, "parent_id": parent,
                                "block": False, "links": []}
        return self.node(cid)

    def ou_update(self, oid: str, body: dict) -> dict:
        c = self.ou_get(oid)
        node = self.node(c["id"])
        f = Fields()
        changes = {}
        if "description" in body:
            changes["description"], err = validate.optional_text(body.get("description"), 1024)
            f.add("description", err)
        if "block_inheritance" in body:
            v, err = validate.boolean(body.get("block_inheritance"))
            f.add("block_inheritance", err)
            if not err and node["type"] != "ou" and v:
                f.add("block_inheritance", "Nur bei Organisationseinheiten möglich.")
            changes["block"] = bool(v)
        if "name" in body and body.get("name") != node["name"]:
            if node["protected"]:
                raise forbidden("Dieser Container kann nicht umbenannt werden.")
            name, err = validate.object_name(body.get("name"), what="Namen")
            f.add("name", err)
            changes["name"] = name
        f.raise_if_any()
        if "name" in changes and any(
                x["parent_id"] == c["parent_id"] and x["type"] == "ou" and x["id"] != c["id"]
                and _cf(x["name"]) == _cf(changes["name"]) for x in self.containers.values()):
            raise invalid({"name": "Es gibt hier schon eine Organisationseinheit mit diesem Namen."})
        c.update(changes)
        return self.node(c["id"])

    def ou_delete(self, oid: str, recursive: bool) -> None:
        c = self.ou_get(oid)
        if self.node(c["id"])["protected"]:
            raise forbidden("Dieser Container kann nicht gelöscht werden.")
        inside = self.below(c["id"])
        direct = [x for x in self.containers.values() if x["parent_id"] == c["id"]]
        direct += [o for _k, o in self.objects() if o["parent_id"] == c["id"]]
        if direct and not recursive:
            raise conflict("Die Organisationseinheit ist nicht leer.")
        if any(x["is_dc"] and x["parent_id"] in inside for x in self.computers.values()):
            raise forbidden("In der Organisationseinheit liegt ein Domänencontroller.")
        for kind, o in list(self.objects()):
            if o["parent_id"] in inside:
                del {"user": self.users, "group": self.groups, "computer": self.computers}[kind][o["id"]]
                self.forget(o["id"])
        for x in inside:
            del self.containers[x]

    def move(self, body: dict) -> dict:
        ids = body.get("ids")
        f = Fields()
        if not isinstance(ids, list) or not ids:
            f.add("ids", "Bitte Objekte auswählen.")
        if not body.get("target_id"):
            f.add("target_id", "Bitte ein Ziel auswählen.")
        f.raise_if_any()
        target = self.container_of_id(body["target_id"], "target_id")
        moves = []
        for i, oid in enumerate(ids):
            g = validate.guid(oid) if isinstance(oid, str) else None
            kind = self.kind(g) if g else None
            if kind is None:
                f.add(f"ids.{i}", "Objekt nicht gefunden.")
                continue
            o = self.obj(g)
            if kind not in ("user", "group", "computer", "ou"):
                f.add(f"ids.{i}", "Dieses Objekt kann nicht verschoben werden.")
                continue
            if kind == "ou":
                if self.node(g)["protected"]:
                    f.add(f"ids.{i}", "Dieser Container kann nicht verschoben werden.")
                    continue
                if self.containers[target]["type"] not in ("domain", "ou"):
                    f.add("target_id", "Organisationseinheiten können nur in die Domäne oder eine andere "
                                       "Organisationseinheit verschoben werden.")
                    continue
                if target in self.below(g):
                    f.add("target_id", "Eine Organisationseinheit kann nicht in sich selbst verschoben werden.")
                    continue
            if kind == "computer" and o["is_dc"]:
                f.add(f"ids.{i}", "Domänencontroller bleiben in „Domain Controllers“.")
                continue
            if (kind == "user" and o["rid"] < 1000) or (kind == "group" and o["builtin"]):
                f.add(f"ids.{i}", "Integrierte Objekte können nicht verschoben werden.")
                continue
            if o["parent_id"] == target:
                continue
            if kind == "ou":
                taken = any(x["parent_id"] == target and x["type"] == "ou" and _cf(x["name"]) == _cf(o["name"])
                            for x in self.containers.values())
            else:
                taken = self.name_taken(target, self.cn(kind, o))
            if taken:
                f.add(f"ids.{i}", "Im Ziel gibt es schon ein Objekt mit diesem Namen.")
                continue
            moves.append(o)
        f.raise_if_any()
        for o in moves:
            o["parent_id"] = target
        return {"moved": len(moves)}

    # --- domain, status, time ------------------------------------------------------------------------------

    def ntp_info(self) -> dict:
        return {"running": True, "available": True, "message": ""}

    def time_info(self) -> dict:
        servers = list(self.settings["ntp_servers"])
        sources = [dict(s) for s in d.NTP_SOURCES if s["name"] in servers]
        known = {s["name"] for s in sources}
        for i, name in enumerate(s for s in servers if s not in known):  # added by a visitor: shown as reachable
            sources.append({"address": f"203.0.113.{100 + i}", "name": name, "stratum": 2, "reachable": True,
                            "selected": False, "offset_ms": 2.1, "last_rx_s": 45})
        if sources:
            for s in sources:
                s["selected"] = False
            sources[0]["selected"] = True
        selected = sources[0] if sources else None
        tracking = {"correction_s": -selected["offset_ms"] / 1000} if selected else None
        uptime = max(0.0, self.clock() - self.started) + 26 * d.DAY
        ev = ntptime.evaluate(servers, tracking, sources, True, uptime)
        return {"now": ntptime.now_iso(), "servers": servers, "sources": sources, **ev, "serving": self.ntp_info()}

    def ntp_status(self) -> dict:
        return {**self.ntp_info(), "time": ntptime.compact(self.time_info())}

    def set_ntp_servers(self, body: dict) -> dict:
        self.settings["ntp_servers"] = ntptime.check_servers(body)
        return self.time_info()

    def domain_brief(self) -> dict:
        return {"realm": d.REALM, "netbios_domain": d.NETBIOS, "hostname": d.DC_HOST, "host_ip": d.DC_IP}

    def setup_info(self) -> dict:
        done = self.ago(92 * d.DAY)
        return {"state": "ready", "error": "", "existing_domain": False, "started_at": done - 71000,
                "finished_at": done, "log": [],
                "defaults": {"hostname": d.DC_HOST, "host_ips": [d.DC_IP], "dns_forwarder": "127.0.0.1"},
                "domain": self.domain_brief()}

    def status(self) -> dict:
        started = self.ago(26 * d.DAY)
        return {"version": self.version, "core_mode": False, "state": "ready", "started_at": started,
                "samba": {"state": "running", "pid": 41, "since": started + 3000, "restarts": 0, "last_exit": "",
                          "services": {"ldap": True, "kerberos": True, "smb": True, "dns": True}},
                "ntp": self.ntp_status(), "domain": self.domain_brief()}

    def domain_info(self) -> dict:
        ntp = self.ntp_status()
        resolver = {"ok": True, "nameserver": "127.0.0.1", "message": ""}
        warnings = []
        if ntp["time"]["status"] in ("warn", "error") and ntp["time"]["message"]:
            warnings.append(ntp["time"]["message"])
        return {
            "realm": d.REALM, "kerberos_realm": d.REALM.upper(), "netbios_domain": d.NETBIOS, "base_dn": d.BASE_DN,
            "sid": d.DOMAIN_SID, "dc": {"hostname": d.DC_HOST, "fqdn": f"{d.DC_HOST}.{d.REALM}", "ip": d.DC_IP},
            "domain_level": "2008_R2", "forest_level": "2008_R2", "samba_version": "4.22.3-Debian",
            "fsmo": {k: d.DC_HOST for k in ("schema", "naming", "pdc", "rid", "infrastructure", "domain_dns",
                                            "forest_dns")},
            "upn_suffixes": [d.REALM],
            "counts": {"users": sum(1 for u in self.users.values() if u["username"] != "krbtgt"),
                       "groups": len(self.groups), "computers": len(self.computers),
                       "ous": sum(1 for c in self.containers.values() if c["type"] == "ou"), "gpos": len(self.gpos)},
            "dns_forwarder": self.settings["dns_forwarder"], "dns_port": 5300,
            "ntp": ntp, "idmap": dict(d.IDMAP), "resolver": resolver, "warnings": warnings,
        }

    def update_forwarder(self, body: dict) -> dict:
        fwd, err = validate.forwarder(body.get("dns_forwarder"))
        if err:
            raise invalid({"dns_forwarder": err})
        self.settings["dns_forwarder"] = fwd  # the fake Samba forwards nothing anywhere
        return self.domain_info()

    def set_password_policy(self, body: dict) -> dict:
        cur = dict(self.policy)
        f = Fields()
        for key in body:
            if key not in cur:
                f.add(key, "Unbekannte Einstellung.")
        new = dict(cur)
        for key, (lo, hi) in PP_RULES.items():
            if key in body:
                v, err = validate.integer(body[key], lo, hi)
                f.add(key, err)
                new[key] = v
        if "complexity" in body:
            v, err = validate.boolean(body["complexity"])
            f.add("complexity", err)
            new["complexity"] = v
        f.raise_if_any()
        if new["max_age_days"] and new["min_age_days"] >= new["max_age_days"]:
            f.add("min_age_days", "Muss kleiner als das maximale Kennwortalter sein.")
        if new["lockout_duration_minutes"] and new["lockout_window_minutes"] > new["lockout_duration_minutes"]:
            f.add("lockout_window_minutes", "Darf nicht länger als die Sperrdauer sein.")
        f.raise_if_any()
        self.policy = new
        return dict(self.policy)

    # --- dbcheck (a background job like monitor.DbCheck, without samba-tool) -------------------------------

    def dbcheck_start(self, fix: bool) -> None:
        if self.dbcheck["running"]:
            raise conflict("Die Datenbankprüfung läuft bereits.")
        self.dbcheck.update(running=True, fix=fix, started_at=self.now_ms(), finished_at=0)
        timer = threading.Timer(DBCHECK_SECONDS, self._dbcheck_done)
        timer.daemon = True
        timer.start()

    def _dbcheck_done(self) -> None:
        n = 4127 + self._count() - self._objects  # Core's number, plus what visitors added
        with self.lock:
            self.dbcheck.update(running=False, finished_at=self.now_ms(), ok=True, errors=0,
                                output=f"Checking {n} objects\nChecked {n} objects (0 errors)\n")

    def tick(self) -> None:
        """The daily check at 03:30 local time (monitor.Monitor.check_daily)."""
        lt = time.localtime(self.clock())
        today = time.strftime("%Y-%m-%d", lt)
        if (lt.tm_hour, lt.tm_min) < DAILY_AT or self._dbcheck_day == today:
            return
        with self.lock:
            self._dbcheck_day = today
            if not self.dbcheck["running"]:
                self.dbcheck_start(fix=False)

    def start(self) -> None:
        threading.Thread(target=self._loop, name="demo-monitor", daemon=True).start()

    def _loop(self) -> None:
        while not self._stop.wait(TICK):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the loop must keep running
                log.exception("demo monitor failed")

    def stop(self) -> None:
        self._stop.set()

    # --- Group Policy --------------------------------------------------------------------------------------

    @staticmethod
    def _link_dn(gid: str) -> str:
        return f"cn={{{gid.upper()}}},cn=policies,cn=system,{d.BASE_DN}"

    def _group_by_sid(self, sid: str):
        g = next((x for x in self.groups.values() if x["sid"] == sid), None)
        return {"id": g["id"], "name": g["name"]} if g else None

    def _group_by_id(self, gid):
        g = validate.guid(gid) if isinstance(gid, str) else None
        kind = self.kind(g) if g else None
        if kind is None:
            return "Gruppe nicht gefunden."
        if kind != "group":
            return "Das ist keine Gruppe."
        o = self.groups[g]
        if o["type"] != "security":
            return "Nur Sicherheitsgruppen wirken bei der Zielgruppenadressierung (keine Verteilergruppen)."
        return {"name": f"{d.NETBIOS}\\{o['name']}", "sid": o["sid"]}

    def _account(self, kind: str, o: dict):
        if kind not in ("user", "group") or (kind == "group" and o["type"] != "security"):
            return None
        return {"id": o["id"], "name": f"{d.NETBIOS}\\{self.sam(kind, o)}", "sid": self.sid(kind, o), "kind": kind}

    def _context(self) -> gpp.Context:
        def account_by_id(oid):
            g = validate.guid(oid) if isinstance(oid, str) else None
            kind = self.kind(g) if g else None
            if kind is None:
                return "Konto nicht gefunden."
            return self._account(kind, self.obj(g)) or "Nur Domänenbenutzer und Sicherheitsgruppen."

        def account_by_sid(sid):
            for kind, o in self.objects():
                if self.sid(kind, o) == sid:
                    a = self._account(kind, o)
                    return {"id": a["id"], "name": a["name"], "kind": a["kind"]} if a else None
            return None

        da_sid = f"{d.DOMAIN_SID}-512"
        da = account_by_sid(da_sid)
        return gpp.Context(group_by_sid=self._group_by_sid, group_by_id=self._group_by_id,
                           account_by_id=account_by_id, account_by_sid=account_by_sid, domain_admins_sid=da_sid,
                           domain_admins_id=da["id"] if da else "",
                           domain_admins_name=da["name"] if da else f"{d.NETBIOS}\\Domain Admins")

    def _links_of(self, gid: str) -> list[dict]:
        out = []
        for cid, c in self.containers.items():
            for i, link in enumerate(gplink.by_order(c["links"])):
                if link.guid == gid:
                    out.append({"target_id": cid, "target_name": c["name"],
                                "target_type": c["type"] if c["type"] in ("domain", "ou") else "other",
                                "target_path": self.path(cid), "enabled": link.enabled, "enforced": link.enforced,
                                "order": i + 1})
        out.sort(key=lambda x: (x["target_path"].casefold(), x["order"]))
        return out

    def gpo_json(self, g: dict, details: bool = False) -> dict:
        counts = {"drives": len(drives.items(g["prefs"]["drives"])) if "drives" in g["prefs"] else 0}
        for kind in gpp.KINDS.values():
            counts[kind.name] = len(gpp.items(g["prefs"][kind.route])) if kind.route in g["prefs"] else 0
        out = {"id": g["id"], "guid": "{" + g["id"].upper() + "}", "name": g["name"], "status": g["status"],
               "builtin": g["id"] in (d.gpo_id("Default Domain Policy"), d.gpo_id("Default Domain Controllers Policy")),
               "created_at": g["created_at"], "changed_at": g["changed_at"], "version": dict(g["version"]),
               "links": self._links_of(g["id"]), "sysvol_ok": True, "drive_count": counts["drives"],
               "preference_counts": counts}
        if details:
            out["settings"] = gpsettings.decode(g["entries"], g["scripts"])
            out["other_settings"] = copy.deepcopy(g["other"])
        return out

    def gpo_find(self, oid: str) -> dict:
        g = validate.guid(oid)
        if not g or g not in self.gpos:
            raise not_found("Gruppenrichtlinie nicht gefunden.")
        return self.gpos[g]

    def gpo_list(self) -> list[dict]:
        return sorted((self.gpo_json(g) for g in self.gpos.values()), key=lambda g: g["name"].casefold())

    def _gpo_name(self, value, f: Fields, exclude: str | None = None) -> str:
        name, err = validate.optional_text(value, 200)
        if not err and not name:
            err = "Bitte einen Namen angeben."
        f.add("name", err)
        if not err and any(gid != exclude and _cf(g["name"]) == _cf(name) for gid, g in self.gpos.items()):
            f.add("name", "Eine Gruppenrichtlinie mit diesem Namen gibt es schon.")
        return name

    def gpo_create(self, body: dict) -> dict:
        f = Fields()
        name = self._gpo_name(body.get("name"), f)
        f.raise_if_any()
        gid, now = str(uuid.uuid4()), self.now_ms()
        self.gpos[gid] = {"id": gid, "name": name, "status": "enabled", "created_at": now, "changed_at": now,
                          "version": {"computer": 0, "user": 0}, "entries": {}, "scripts": {}, "prefs": {},
                          "other": {"computer": 0, "user": 0, "extensions": []}}
        return self.gpo_json(self.gpos[gid], details=True)

    def gpo_update(self, oid: str, body: dict) -> dict:
        g = self.gpo_find(oid)
        f = Fields()
        changes = {}
        for key in body:
            if key not in ("name", "status"):
                f.add(key, "Dieses Feld kann hier nicht geändert werden.")
        if "name" in body and body["name"] != g["name"]:
            if self.gpo_json(g)["builtin"]:
                raise forbidden("Die Standardrichtlinien können nicht umbenannt werden.")
            changes["name"] = self._gpo_name(body.get("name"), f, exclude=g["id"])
        if "status" in body:
            if body["status"] not in STATUS_FLAGS:
                f.add("status", "Erlaubt: enabled, user_disabled, computer_disabled, disabled.")
            else:
                changes["status"] = body["status"]
        f.raise_if_any()
        if changes:
            g.update(changes, changed_at=self.now_ms())
        return self.gpo_json(g, details=True)

    def gpo_delete(self, oid: str) -> None:
        g = self.gpo_find(oid)
        if self.gpo_json(g)["builtin"]:
            raise forbidden("Die Standardrichtlinien können nicht gelöscht werden.")
        for c in self.containers.values():
            c["links"] = gplink.remove(c["links"], g["id"])
        del self.gpos[g["id"]]

    def _bump(self, g: dict, scopes) -> None:
        v = g["version"]
        if "computer" in scopes:
            v["computer"] = (v["computer"] + 1) & 0xFFFF or 1
        if "user" in scopes:
            v["user"] = (v["user"] + 1) & 0xFFFF or 1
        g["changed_at"] = self.now_ms()

    def gpo_settings(self, oid: str, body: dict) -> dict:
        g = self.gpo_find(oid)
        settings = body.get("settings")
        if not isinstance(settings, dict):
            raise invalid({"settings": "Bitte ein Objekt mit Einstellungen angeben."})
        entries, scripts, _, changed = gpsettings.apply(g["entries"], g["scripts"], settings, d.REALM)
        if changed:
            g["entries"], g["scripts"] = entries, scripts
            self._bump(g, changed)
        return self.gpo_json(g, details=True)

    def drives_get(self, oid: str) -> dict:
        g = self.gpo_find(oid)
        root = g["prefs"].get("drives") or drives.parse(b"")
        return {"items": [drives.to_json(e, self._group_by_sid) for e in drives.items(root)]}

    def drives_put(self, oid: str, body: dict) -> dict:
        g = self.gpo_find(oid)
        root, changed = drives.apply(g["prefs"].get("drives") or drives.parse(b""), body.get("items"),
                                     self._group_by_id)
        if changed:
            g["prefs"]["drives"] = root
            self._bump(g, {"user"})
        return {**self.drives_get(oid), "version": dict(g["version"])}

    def prefs_get(self, oid: str, kind: gpp.Kind) -> dict:
        g = self.gpo_find(oid)
        root = g["prefs"].get(kind.route) or gpp.parse(kind, b"")
        ctx = self._context()
        return {"items": [gpp.to_json(kind, e, ctx) for e in gpp.items(root)]}

    def prefs_put(self, oid: str, kind: gpp.Kind, body: dict) -> dict:
        g = self.gpo_find(oid)
        root, changed = gpp.apply(kind, g["prefs"].get(kind.route) or gpp.parse(kind, b""), body.get("items"),
                                  self._context())
        if changed:
            g["prefs"][kind.route] = root
            self._bump(g, {kind.scope})
        return {**self.prefs_get(oid, kind), "version": dict(g["version"])}

    def _link_target(self, target_id, field: str = "target_id") -> dict:
        g = validate.guid(target_id) if isinstance(target_id, str) else None
        if not g or self.kind(g) is None:
            raise invalid({field: "Ziel nicht gefunden."})
        if self.kind(g) not in ("domain", "ou"):
            raise invalid({field: "Verknüpfen geht nur mit der Domäne oder einer Organisationseinheit."})
        return self.containers[g]

    def link_add(self, oid: str, body: dict) -> dict:
        g = self.gpo_find(oid)
        f = Fields()
        enabled, err = validate.boolean(body.get("enabled", True))
        f.add("enabled", err)
        enforced, err = validate.boolean(body.get("enforced", False))
        f.add("enforced", err)
        if not body.get("target_id"):
            f.add("target_id", "Bitte ein Ziel auswählen.")
        f.raise_if_any()
        t = self._link_target(body["target_id"])
        if any(link.guid == g["id"] for link in t["links"]):
            raise invalid({"target_id": "Die Richtlinie ist hier schon verknüpft."})
        t["links"] = gplink.add(t["links"], self._link_dn(g["id"]), gplink.opts(enabled, enforced))
        return self.gpo_json(g, details=True)

    def link_update(self, oid: str, target_id: str, body: dict) -> dict:
        g = self.gpo_find(oid)
        t = self._link_target(target_id)
        cur = next((link for link in t["links"] if link.guid == g["id"]), None)
        if cur is None:
            raise not_found("Verknüpfung nicht gefunden.")
        f = Fields()
        enabled, enforced = cur.enabled, cur.enforced
        if "enabled" in body:
            enabled, err = validate.boolean(body["enabled"])
            f.add("enabled", err)
        if "enforced" in body:
            enforced, err = validate.boolean(body["enforced"])
            f.add("enforced", err)
        order = None
        if "order" in body:
            order, err = validate.integer(body["order"], 1, len(t["links"]))
            f.add("order", err)
        f.raise_if_any()
        links = gplink.set_opts(t["links"], g["id"], gplink.opts(enabled, enforced))
        if order:
            links = gplink.move(links, g["id"], order)
        t["links"] = links
        return self.gpo_json(g, details=True)

    def link_delete(self, oid: str, target_id: str) -> None:
        g = self.gpo_find(oid)
        t = self._link_target(target_id)
        if not any(link.guid == g["id"] for link in t["links"]):
            raise not_found("Verknüpfung nicht gefunden.")
        t["links"] = gplink.remove(t["links"], g["id"])

    def inheritance(self, oid: str) -> dict:
        c = self.ou_get(oid)
        chain = [{"id": x, "name": self.containers[x]["name"], "links": self.containers[x]["links"],
                  "block": self.containers[x]["block"]} for x in self.chain(c["id"])]
        gpos = {gid: {"name": g["name"], "enabled": g["status"] != "disabled"} for gid, g in self.gpos.items()}
        return {"block_inheritance": c["block"], "items": gplink.inheritance(chain, gpos)}

    # --- DNS -----------------------------------------------------------------------------------------------

    def zone(self, name: str) -> tuple[str, dict]:
        z = (name or "").lower().rstrip(".")
        if z not in self.zones:
            raise not_found("Zone nicht gefunden.")
        return z, self.zones[z]

    def record_json(self, zone: str, r: dict) -> dict:
        system_zone = self.zones[zone]["system"]
        fqdn, t, value = r["name"], r["type"], r["value"]
        dc = f"{d.DC_HOST}.{d.REALM}"
        system = (system_zone or t in ("SOA", "NS") or fqdn.split(".")[0].startswith("_") or fqdn == dc
                  or fqdn in (f"domaindnszones.{d.REALM}", f"forestdnszones.{d.REALM}")
                  or (fqdn == zone and t in ("A", "AAAA") and value == d.DC_IP)
                  or t not in dnszone.WRITABLE + ("SOA", "NS"))
        return {"id": dnszone._rid(fqdn, t, value, r["priority"], r["weight"], r["port"]), "zone": zone,
                "name": fqdn, "type": t, "value": value, "ttl": r["ttl"], "priority": r["priority"],
                "weight": r["weight"], "port": r["port"], "dynamic": r["dynamic"], "system": bool(system)}

    def zones_list(self) -> list[dict]:
        out = [{"name": name, "partition": z["partition"], "reverse": name.endswith((".in-addr.arpa", ".ip6.arpa")),
                "record_count": len(z["records"]), "system": z["system"]} for name, z in self.zones.items()]
        out.sort(key=lambda z: (z["system"], z["name"]))
        return out

    def records(self, zone: str, q) -> list[dict]:
        name, z = self.zone(zone)
        out = [self.record_json(name, r) for r in z["records"]]
        if q.q("type"):
            out = [r for r in out if r["type"] == q.q("type").upper()]
        term = q.q("q").lower()
        if term:
            out = [r for r in out if term in r["name"] or term in r["value"].lower()]
        out.sort(key=lambda r: (r["name"], r["type"], r["priority"], r["value"]))
        return out

    def _conflicts(self, zone: str, recs: list[dict], new: dict, f: Fields) -> None:
        types = [r["type"] for r in recs if r["name"] == new["name"]]
        if new["type"] == "CNAME" and types:
            f.add("name", "Neben einem CNAME darf es keine anderen Einträge mit diesem Namen geben.")
        if new["type"] != "CNAME" and "CNAME" in types:
            f.add("name", "Für diesen Namen gibt es schon einen CNAME.")
        new_id = dnszone._rid(new["name"], new["type"], new["value"], new["priority"], new["weight"], new["port"])
        if any(self.record_json(zone, r)["id"] == new_id for r in recs if r["name"] == new["name"]):
            f.add("value", "Diesen Eintrag gibt es schon.")

    def record_create(self, zone: str, body: dict) -> dict:
        name, z = self.zone(zone)
        if z["system"]:
            raise forbidden("Die Zone _msdcs verwaltet Samba selbst.")
        r = dnszone._check(None, name, body)  # pure: validation only
        f = Fields()
        self._conflicts(name, z["records"], r, f)
        f.raise_if_any()
        rec = {**r, "dynamic": False}
        z["records"].append(rec)
        return self.record_json(name, rec)

    def _locate(self, zone: str, rid: str) -> tuple[str, dict, int]:
        name, z = self.zone(zone)
        for i, r in enumerate(z["records"]):
            if self.record_json(name, r)["id"] == rid:
                return name, z, i
        raise not_found("Eintrag nicht gefunden.")

    def record_update(self, zone: str, rid: str, body: dict) -> dict:
        name, z, i = self._locate(zone, rid)
        if self.record_json(name, z["records"][i])["system"]:
            raise forbidden("Diesen Eintrag braucht der Domänencontroller; er kann nicht geändert werden.")
        r = dnszone._check(None, name, body)
        rest = z["records"][:i] + z["records"][i + 1:]
        f = Fields()
        self._conflicts(name, rest, r, f)
        f.raise_if_any()
        rec = {**r, "dynamic": False}
        z["records"] = rest + [rec]
        return self.record_json(name, rec)

    def record_delete(self, zone: str, rid: str) -> None:
        name, z, i = self._locate(zone, rid)
        if self.record_json(name, z["records"][i])["system"]:
            raise forbidden("Diesen Eintrag braucht der Domänencontroller; er kann nicht gelöscht werden.")
        del z["records"][i]

    # --- NETLOGON scripts (sysvol.py in the temporary directory) -------------------------------------------

    def scripts_list(self) -> list[dict]:
        return sysvol.scripts_list(self.cfg, d.REALM)

    def script_get(self, name: str) -> dict:
        return sysvol.script_get(self.cfg, d.REALM, name)

    def script_put(self, name: str, body: dict) -> dict:
        return sysvol.script_put(self.cfg, d.REALM, name, body, reset=lambda cfg: None)  # no samba-tool here

    def script_delete(self, name: str) -> None:
        sysvol.script_delete(self.cfg, d.REALM, name)

    # --- routes --------------------------------------------------------------------------------------------

    def router(self) -> Router:
        """The routes of routes.build with the same paths, methods and auth flags, answered by the fake; read-only."""
        r = Router()
        r.writes = ALLOWED_WRITES

        def add(method: str, path: str, fn, **kw):
            def handler(req):
                with self.lock:
                    return fn(req)
            r.add(method, path, handler, **kw)

        def body_bool(req, name: str, default: bool = False) -> bool:
            v = req.json().get(name, default)
            if not isinstance(v, bool):
                raise invalid({name: "Bitte true oder false angeben."})
            return v

        def no_content(fn):
            def handler(req):
                fn(req)
                return Response(204)
            return handler

        def created(fn):
            return lambda req: Response(201, fn(req))

        p = lambda req, k="id": req.params[k]  # noqa: E731

        # Core protocol
        add("GET", "/core/health", lambda req: {"ok": True, "version": self.version, "state": "ready"}, auth=False)
        add("GET", "/core/manifest", lambda req: manifest())
        add("POST", "/core/backup/prepare", no_content(lambda req: None))  # nothing to stop

        # Setup and status: the domain is set up; setting it up again would set the Administrator password
        add("GET", "/api/setup", lambda req: self.setup_info())
        add("POST", "/api/setup", locked)
        add("GET", "/api/status", lambda req: self.status())

        # Domain
        add("GET", "/api/domain", lambda req: self.domain_info())
        add("GET", "/api/time", lambda req: self.time_info())
        add("PUT", "/api/time", lambda req: self.set_ntp_servers(req.json()))
        add("PUT", "/api/domain/settings", lambda req: self.update_forwarder(req.json()))
        add("GET", "/api/domain/password-policy", lambda req: dict(self.policy))
        add("PUT", "/api/domain/password-policy", lambda req: self.set_password_policy(req.json()))
        add("GET", "/api/domain/dbcheck", lambda req: dict(self.dbcheck))

        def dbcheck_start(req):
            self.dbcheck_start(body_bool(req, "fix"))
            return Response(202, {"running": True})
        add("POST", "/api/domain/dbcheck", dbcheck_start)

        # OUs
        add("GET", "/api/ous", lambda req: self.tree())
        add("POST", "/api/ous", created(lambda req: self.ou_create(req.json())))
        add("PUT", f"/api/ous/{ID}", lambda req: self.ou_update(p(req), req.json()))
        add("DELETE", f"/api/ous/{ID}", no_content(lambda req: self.ou_delete(p(req), req.flag("recursive"))))
        add("GET", f"/api/ous/{ID}/gpo-inheritance", lambda req: self.inheritance(p(req)))
        add("POST", "/api/move", lambda req: self.move(req.json()))

        # Users
        add("GET", "/api/users", lambda req: self.users_list(req))
        add("POST", "/api/users", created(lambda req: self.user_create(req.json())))
        add("GET", f"/api/users/{ID}", lambda req: self.user_json(self.find(p(req), self.users, "Benutzer"), True))
        add("PUT", f"/api/users/{ID}", lambda req: self.user_update(p(req), req.json()))
        add("DELETE", f"/api/users/{ID}", no_content(lambda req: self.user_delete(p(req))))
        add("POST", f"/api/users/{ID}/password", locked)
        add("POST", f"/api/users/{ID}/unlock", no_content(lambda req: self.user_unlock(p(req))))
        add("PUT", f"/api/users/{ID}/groups", lambda req: self.user_set_groups(p(req), req.json()))

        # Groups
        add("GET", "/api/groups", lambda req: self.groups_list(req))
        add("POST", "/api/groups", created(lambda req: self.group_create(req.json())))
        add("GET", f"/api/groups/{ID}", lambda req: self.group_json(self.find(p(req), self.groups, "Gruppe"), True))
        add("PUT", f"/api/groups/{ID}", lambda req: self.group_update(p(req), req.json()))
        add("PUT", f"/api/groups/{ID}/members", lambda req: self.group_set_members(p(req), req.json()))
        add("DELETE", f"/api/groups/{ID}", no_content(lambda req: self.group_delete(p(req))))

        # Computers; the offline domain join exports a machine password: locked (bearer token only, like the API)
        add("GET", "/api/computers", lambda req: self.computers_list(req))
        add("GET", f"/api/computers/{ID}",
            lambda req: self.computer_json(self.find(p(req), self.computers, "Computer"), True))
        add("PUT", f"/api/computers/{ID}", lambda req: self.computer_update(p(req), req.json()))
        add("DELETE", f"/api/computers/{ID}", no_content(lambda req: self.computer_delete(p(req))))
        add("POST", "/api/computers/odj", locked, session=False)

        # DNS
        zone = "{zone:[A-Za-z0-9._-]+}"
        rec = "{rid:[0-9a-f]{16}}"
        add("GET", "/api/dns/zones", lambda req: self.zones_list())
        add("GET", f"/api/dns/zones/{zone}/records", lambda req: self.records(p(req, "zone"), req))
        add("POST", f"/api/dns/zones/{zone}/records", created(lambda req: self.record_create(p(req, "zone"),
                                                                                             req.json())))
        add("PUT", f"/api/dns/zones/{zone}/records/{rec}",
            lambda req: self.record_update(p(req, "zone"), p(req, "rid"), req.json()))
        add("DELETE", f"/api/dns/zones/{zone}/records/{rec}",
            no_content(lambda req: self.record_delete(p(req, "zone"), p(req, "rid"))))

        # Group Policy
        add("GET", "/api/gpos", lambda req: self.gpo_list())
        add("GET", "/api/gpos/catalog", lambda req: gpsettings.CATALOG)
        add("GET", f"/api/gpos/{ID}", lambda req: self.gpo_json(self.gpo_find(p(req)), True))
        add("POST", "/api/gpos", created(lambda req: self.gpo_create(req.json())))
        add("PUT", f"/api/gpos/{ID}", lambda req: self.gpo_update(p(req), req.json()))
        add("DELETE", f"/api/gpos/{ID}", no_content(lambda req: self.gpo_delete(p(req))))
        add("PUT", f"/api/gpos/{ID}/settings", lambda req: self.gpo_settings(p(req), req.json()))
        add("GET", f"/api/gpos/{ID}/drives", lambda req: self.drives_get(p(req)))
        add("PUT", f"/api/gpos/{ID}/drives", lambda req: self.drives_put(p(req), req.json()))
        for kind in gpp.KINDS.values():
            add("GET", f"/api/gpos/{ID}/{kind.route}", lambda req, k=kind: self.prefs_get(p(req), k))
            add("PUT", f"/api/gpos/{ID}/{kind.route}", lambda req, k=kind: self.prefs_put(p(req), k, req.json()))
        target = "{target:[0-9a-fA-F-]{36}}"
        add("POST", f"/api/gpos/{ID}/links", created(lambda req: self.link_add(p(req), req.json())))
        add("PUT", f"/api/gpos/{ID}/links/{target}", lambda req: self.link_update(p(req), p(req, "target"), req.json()))
        add("DELETE", f"/api/gpos/{ID}/links/{target}",
            no_content(lambda req: self.link_delete(p(req), p(req, "target"))))

        # NETLOGON scripts
        name = "{name:[A-Za-z0-9._-]+}"
        add("GET", "/api/scripts", lambda req: self.scripts_list())
        add("GET", f"/api/scripts/{name}", lambda req: self.script_get(p(req, "name")))
        add("PUT", f"/api/scripts/{name}", lambda req: self.script_put(p(req, "name"), req.json()))
        add("DELETE", f"/api/scripts/{name}", no_content(lambda req: self.script_delete(p(req, "name"))))
        return r


class Running:
    """What main() needs: the router, the web interface and the cleanup of the temporary directory."""

    def __init__(self, demo: Demo, web: ui.Ui, root: str):
        self.demo = demo
        self.web = web
        self.root = root

    def router(self) -> Router:
        return self.demo.router()

    def close(self) -> None:
        self.demo.stop()
        shutil.rmtree(self.root, ignore_errors=True)


def start(env, version: str, clock=time.time) -> Running:
    """A fresh fake domain and the web interface (user demo, password pk95-demo-2026) in a new temporary directory.
    Nothing is read from or written to the data volume; passkeys are off (ui.py answers their paths in the demo)."""
    root = tempfile.mkdtemp(prefix="pk95ad-demo-")
    try:
        demo = Demo(root, version, clock)
        web = ui.demo_ui(env, version, os.path.join(root, "ui"), USER, PASSWORD, ALLOWED_WRITES)
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return Running(demo, web, root)

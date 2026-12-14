"""Sample data of the demo mode (PK95_DEMO=1, demo.py): the domain ad.muster.example of the Muster GmbH.

A port of PK95 Core's demo of this app (app/Demo/Apps/AdDemo.php in Core v1.39.0): the same names, numbers and
states, the same object ids and the same pseudo-random ages (PHP's Mt19937 seeded with crc32 of a key, so a value
is stable for its key), so the app looks the same standalone and in Core. Times are relative to the start of the
app. Only example values: *.muster.example, the demo network 192.168.10.0/24 of the Muster GmbH, documentation
addresses; the NTP servers are names to show, the demo never contacts anything.
"""

from __future__ import annotations

import hashlib
import random
import time
import zlib

REALM = "ad.muster.example"
NETBIOS = "MUSTER"
DC_HOST = "srv-dc01"
DC_IP = "192.168.10.10"
FILE_SERVER = "srv-file01"
DOMAIN_SID = "S-1-5-21-2847163950-1093826457-3920571846"
BASE_DN = "DC=ad,DC=muster,DC=example"
DAY = 86400

# OUs and containers: path -> (type, description, block_inheritance)
OUS = {
    "": ("domain", "", False),
    "Benutzer": ("ou", "Konten der Mitarbeiterinnen und Mitarbeiter", False),
    "Builtin": ("builtin", "", False),
    "Computer": ("ou", "Arbeitsplätze und Notebooks der Mitarbeiter", False),
    "Computer/Arbeitsplätze": ("ou", "Stationäre PCs im Büro", False),
    "Computer/Notebooks": ("ou", "Mobile Geräte, auch im Homeoffice", False),
    "Computers": ("container", "", False),
    "Domain Controllers": ("ou", "", False),
    "Gruppen": ("ou", "Abteilungs- und Berechtigungsgruppen", False),
    "Server": ("ou", "Mitgliedsserver (keine Client-Richtlinien)", True),
    "Users": ("container", "", False),
}

# Staff accounts in OU Benutzer: username, given name, surname, description, department groups, extras.
PEOPLE = [
    ("a.schmidt", "Anna", "Schmidt", "Geschäftsführerin", ["Geschäftsführung"]),
    ("b.koenig", "Bernd", "König", "Prokurist", ["Geschäftsführung"]),
    ("m.huber", "Melanie", "Huber", "Assistenz der Geschäftsführung", ["Geschäftsführung"]),
    ("s.wagner", "Sabine", "Wagner", "Vertriebsleitung", ["Vertrieb"]),
    ("j.weber", "Jonas", "Weber", "Vertrieb, Key Account", ["Vertrieb"], {"locked": True}),
    ("k.schulz", "Katrin", "Schulz", "Vertrieb Innendienst", ["Vertrieb"]),
    ("m.meyer", "Markus", "Meyer", "Vertrieb Außendienst Nord", ["Vertrieb"]),
    ("n.wolf", "Nina", "Wolf", "Vertrieb Innendienst", ["Vertrieb"]),
    ("s.krueger", "Stefan", "Krüger", "Vertrieb Außendienst Süd", ["Vertrieb"]),
    ("t.lange", "Tobias", "Lange", "Angebotswesen", ["Vertrieb"]),
    ("r.bauer", "Ralf", "Bauer", "Vertrieb, ausgeschieden zum 30.09.", [], {"enabled": False}),
    ("l.fischer", "Lea", "Fischer", "Leitung Buchhaltung", ["Buchhaltung"]),
    ("j.schaefer", "Julia", "Schäfer", "Lohnbuchhaltung", ["Buchhaltung"]),
    ("c.braun", "Christina", "Braun", "Kreditorenbuchhaltung", ["Buchhaltung"]),
    ("s.walter", "Sandra", "Walter", "Debitorenbuchhaltung (Teilzeit)", ["Buchhaltung"]),
    ("m.hoffmann", "Michael", "Hoffmann", "Leitung Technik", ["Technik"]),
    ("d.koch", "Daniel", "Koch", "Projektingenieur", ["Technik"]),
    ("a.hartmann", "Andreas", "Hartmann", "Konstruktion", ["Technik"]),
    ("j.schmitt", "Jan", "Schmitt", "Konstruktion", ["Technik"]),
    ("s.werner", "Sebastian", "Werner", "Servicetechniker", ["Technik"]),
    ("m.klein", "Martin", "Klein", "Servicetechniker", ["Technik"]),
    ("k.zimmermann", "Kevin", "Zimmermann", "Servicetechniker", ["Technik"]),
    ("f.schwarz", "Frank", "Schwarz", "Arbeitsvorbereitung", ["Technik"]),
    ("l.krause", "Lukas", "Krause", "Qualitätssicherung", ["Technik"]),
    ("p.lehmann", "Patrick", "Lehmann", "Lager und Versand", ["Technik"]),
    ("t.becker", "Thomas", "Becker", "IT-Administration", ["IT-Admins", "Group Policy Creator Owners"]),
    ("l.richter", "Laura", "Richter", "Empfang und Zentrale", []),
    ("f.neumann", "Felix", "Neumann", "Auszubildender Fachinformatiker", []),
    ("e.vogel", "Emily", "Vogel", "Auszubildende Kauffrau für Büromanagement", [],
     {"must_change": True, "never_logged_on": True}),
]

# Built-in and service accounts: username, given name, surname, description, OU path, RID, extras.
SPECIAL_USERS = [
    ("Administrator", "", "", "Built-in account for administering the computer/domain", "Users", 500,
     {"builtin": True, "display": "Administrator"}),
    ("Guest", "", "", "Built-in account for guest access to the computer/domain", "Users", 501,
     {"builtin": True, "enabled": False, "display": "Guest", "never_logged_on": True}),
    ("krbtgt", "", "", "Key Distribution Center Service Account", "Users", 502,
     {"builtin": True, "enabled": False, "display": "krbtgt", "never_logged_on": True}),
    ("svc-scanner", "Scanner", "Drucker EG",
     "Scan-to-Folder des Multifunktionsgeräts drucker-eg (\\\\srv-file01\\Scans)", "Benutzer", 1109,
     {"never_expires": True, "display": "Scanner Drucker EG"}),
    ("ext.itservice", "IT-Service", "Nord", "Externer Dienstleister, Fernwartung nur nach Freigabe aktivieren",
     "Benutzer", 1140, {"enabled": False, "display": "IT-Service Nord (extern)"}),
]

# Custom groups in OU Gruppen: name -> (RID, description, email)
GROUPS = {
    "Geschäftsführung": (1103, "Geschäftsführung und Prokura", "gf@muster.example"),
    "Vertrieb": (1104, "Vertrieb Innen- und Außendienst", "vertrieb@muster.example"),
    "Buchhaltung": (1105, "Finanz- und Lohnbuchhaltung", "buchhaltung@muster.example"),
    "Technik": (1106, "Konstruktion, Service und Lager", "technik@muster.example"),
    "IT-Admins": (1107, "IT-Administration, lokale Adminrechte auf allen Clients", "it@muster.example"),
    "Alle Mitarbeiter": (1108, "Alle Beschäftigten der Muster GmbH", "team@muster.example"),
}

# Built-in groups: name -> (RID or S-1-5-32 RID, scope, description, in Builtin)
BUILTIN_GROUPS = {
    "Domain Admins": (512, "global", "Designated administrators of the domain", False),
    "Domain Users": (513, "global", "All domain users", False),
    "Domain Guests": (514, "global", "All domain guests", False),
    "Domain Computers": (515, "global", "All workstations and servers joined to the domain", False),
    "Domain Controllers": (516, "global", "All domain controllers in the domain", False),
    "Cert Publishers": (517, "domain_local",
                        "Members of this group are permitted to publish certificates to the directory", False),
    "Schema Admins": (518, "universal", "Designated administrators of the schema", False),
    "Enterprise Admins": (519, "universal", "Designated administrators of the enterprise", False),
    "Group Policy Creator Owners": (520, "global", "Members in this group can modify group policy for the domain",
                                    False),
    "Read-only Domain Controllers": (521, "global",
                                     "Members of this group are Read-Only Domain Controllers in the domain", False),
    "RAS and IAS Servers": (553, "domain_local",
                            "Servers in this group can access remote access properties of users", False),
    "Allowed RODC Password Replication Group": (
        571, "domain_local", "Members in this group can have their passwords replicated to all read-only domain "
                             "controllers in the domain", False),
    "Denied RODC Password Replication Group": (
        572, "domain_local", "Members in this group cannot have their passwords replicated to any read-only domain "
                             "controllers in the domain", False),
    "Administrators": (544, "builtin_local",
                       "Administrators have complete and unrestricted access to the computer/domain", True),
    "Users": (545, "builtin_local",
              "Users are prevented from making accidental or intentional system-wide changes", True),
    "Guests": (546, "builtin_local", "Guests have the same access as members of the Users group by default", True),
    "Account Operators": (548, "builtin_local", "Members can administer domain user and group accounts", True),
    "Server Operators": (549, "builtin_local", "Members can administer domain servers", True),
    "Print Operators": (550, "builtin_local", "Members can administer domain printers", True),
    "Backup Operators": (551, "builtin_local", "Backup Operators can override security restrictions for the sole "
                                               "purpose of backing up or restoring files", True),
    "Remote Desktop Users": (555, "builtin_local", "Members in this group are granted the right to logon remotely",
                             True),
    "Event Log Readers": (573, "builtin_local", "Members of this group can read event logs from local machine", True),
}

# The DNS groups Samba creates in Users: name -> (RID, scope, description)
DNS_GROUPS = {
    "DnsAdmins": (1101, "domain_local", "DNS Administrators Group"),
    "DnsUpdateProxy": (1102, "global", "DNS clients who are permitted to perform dynamic updates on behalf of some "
                                       "other clients (such as DHCP servers)."),
}

# Direct memberships besides the department groups of PEOPLE ("u:" user, "g:" group)
MEMBERS = {
    "Alle Mitarbeiter": ["g:Geschäftsführung", "g:Vertrieb", "g:Buchhaltung", "g:Technik", "g:IT-Admins",
                         "u:l.richter", "u:f.neumann", "u:e.vogel"],
    "IT-Admins": ["u:ext.itservice"],
    "Domain Admins": ["u:Administrator", "g:IT-Admins"],
    "Enterprise Admins": ["u:Administrator"],
    "Schema Admins": ["u:Administrator"],
    "Group Policy Creator Owners": ["u:Administrator"],
    "Administrators": ["u:Administrator", "g:Domain Admins", "g:Enterprise Admins"],
    "Users": ["g:Domain Users"],
    "Guests": ["u:Guest", "g:Domain Guests"],
    "Remote Desktop Users": ["g:IT-Admins"],
    "Event Log Readers": ["g:IT-Admins"],
    "Denied RODC Password Replication Group": ["g:Domain Admins", "g:Enterprise Admins", "g:Schema Admins",
                                               "g:Group Policy Creator Owners", "g:Domain Controllers",
                                               "g:Cert Publishers", "g:Read-only Domain Controllers"],
}

# Computers: name -> (OU path, os, os_version, description, IP, RID)
COMPUTERS = {
    "SRV-DC01": ("Domain Controllers", "Samba", "4.22.3-Debian", "PK95 AD, Domänencontroller", "192.168.10.10", 1000),
    "SRV-FILE01": ("Server", "Samba", "4.22.3-Debian", "PK95 File", "192.168.10.12", 1150),
    "PC-EMPFANG": ("Computer/Arbeitsplätze", "Windows 11 Pro", "10.0 (26100)", "Empfang, Laura Richter",
                   "192.168.10.101", 1151),
    "PC-BUCHHALTUNG1": ("Computer/Arbeitsplätze", "Windows 11 Pro", "10.0 (26100)", "Buchhaltung, Lea Fischer",
                        "192.168.10.102", 1152),
    "PC-BUCHHALTUNG2": ("Computer/Arbeitsplätze", "Windows 11 Pro", "10.0 (26100)", "Buchhaltung, Julia Schäfer",
                        "192.168.10.103", 1153),
    "PC-TECHNIK1": ("Computer/Arbeitsplätze", "Windows 11 Pro", "10.0 (22631)", "CAD-Arbeitsplatz Konstruktion",
                    "192.168.10.104", 1154),
    "NB-SCHMIDT": ("Computer/Notebooks", "Windows 11 Pro", "10.0 (26100)", "Anna Schmidt", "192.168.10.121", 1155),
    "NB-WEBER": ("Computer/Notebooks", "Windows 11 Pro", "10.0 (26100)", "Jonas Weber", "192.168.10.122", 1156),
    "NB-WAGNER": ("Computer/Notebooks", "Windows 11 Pro", "10.0 (26100)", "Sabine Wagner", "192.168.10.123", 1157),
    "NB-HOFFMANN": ("Computer/Notebooks", "Windows 11 Pro", "10.0 (22631)", "Michael Hoffmann", "192.168.10.124",
                    1158),
    "NB-KOCH": ("Computer/Notebooks", "Windows 11 Pro", "10.0 (26100)", "Daniel Koch", "192.168.10.125", 1159),
    "MAC-BECKER": ("Computer/Notebooks", "macOS", "15.1", "MacBook Pro, Thomas Becker", "192.168.10.126", 1160),
    "PC-TECHNIK2": ("Computers", "Windows 11 Pro", "10.0 (26100)", "", "192.168.10.105", 1161),
}

PASSWORD_POLICY = {"min_length": 10, "complexity": True, "history_length": 24, "max_age_days": 180,
                   "min_age_days": 1, "lockout_threshold": 5, "lockout_duration_minutes": 15,
                   "lockout_window_minutes": 15}

NTP_SERVERS = ["de.pool.ntp.org", "ptbtime1.ptb.de"]

# What chrony would report for them (display only: the demo queries nothing).
NTP_SOURCES = [
    {"address": "192.0.2.123", "name": "de.pool.ntp.org", "stratum": 2, "reachable": True, "selected": True,
     "offset_ms": 1.4, "last_rx_s": 33},
    {"address": "198.51.100.17", "name": "de.pool.ntp.org", "stratum": 2, "reachable": True, "selected": False,
     "offset_ms": 2.9, "last_rx_s": 41},
    {"address": "203.0.113.40", "name": "de.pool.ntp.org", "stratum": 3, "reachable": True, "selected": False,
     "offset_ms": -0.8, "last_rx_s": 58},
    {"address": "192.0.2.108", "name": "ptbtime1.ptb.de", "stratum": 1, "reachable": True, "selected": False,
     "offset_ms": 1.6, "last_rx_s": 27},
]

IDMAP = {"xid_range": [20000, 59999], "rfc2307_range": [10000, 19999], "next_xid": 20087, "allocated": 87,
         "ok": True, "message": ""}

DBCHECK_OUTPUT = "Checking 4127 objects\nChecked 4127 objects (0 errors)\n"


# --- ids and stable random numbers --------------------------------------------------------------------------

def ident(key: str) -> str:
    """The GUID-shaped id Core's demo gives an object (md5 of the key)."""
    h = hashlib.md5(("pk95-demo-ad:" + key).encode("utf-8")).hexdigest()
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def ou_id(path: str) -> str:
    return ident("ou:" + path)


def user_id(username: str) -> str:
    return ident("user:" + username.lower())


def group_id(name: str) -> str:
    return ident("group:" + name)


def computer_id(name: str) -> str:
    return ident("computer:" + name.upper())


def gpo_id(name: str) -> str:
    return {"Default Domain Policy": "31b2f340-016d-11d2-945f-00c04fb984f9",
            "Default Domain Controllers Policy": "6ac1786c-016f-11d2-945f-00c04fb984f9"}.get(name) or ident("gpo:" + name)


class Rng:
    """PHP's Random\\Randomizer(new Mt19937(crc32($key))): the same numbers as Core's demo for the same key."""

    def __init__(self, key: str):
        state = [zlib.crc32(key.encode("utf-8")) & 0xFFFFFFFF]
        for i in range(1, 624):
            prev = state[-1]
            state.append((1812433253 * (prev ^ (prev >> 30)) + i) & 0xFFFFFFFF)
        self._r = random.Random()
        self._r.setstate((3, tuple(state + [624]), None))  # MT19937 after init_genrand(seed), as PHP seeds it

    def get_int(self, lo: int, hi: int) -> int:
        """Randomizer::getInt(lo, hi) for ranges below 2**32 (rejection sampling like php_random_range32)."""
        umax = hi - lo
        result = self._r.getrandbits(32)
        if umax == 0xFFFFFFFF:
            return lo + result
        umax += 1
        if umax & (umax - 1) == 0:
            return lo + (result & (umax - 1))
        limit = 0xFFFFFFFF - (0xFFFFFFFF % umax) - 1
        while result > limit:
            result = self._r.getrandbits(32)
        return lo + result % umax


# --- the world ----------------------------------------------------------------------------------------------

def _ms(now: int, seconds_ago: int) -> int:
    return (now - seconds_ago) * 1000


def _user(now: int, username, given, surname, description, ou, rid, extra) -> dict:
    rng = Rng("ad:user:" + username)
    display = extra.get("display") or f"{given} {surname}".strip()
    enabled = extra.get("enabled", True)
    if extra.get("never_logged_on"):
        last_logon = 0
    elif not enabled:
        last_logon = _ms(now, rng.get_int(60, 75) * DAY)
    elif username == "Administrator":
        last_logon = _ms(now, 12 * DAY + 3600)
    elif username == "svc-scanner":
        last_logon = _ms(now, rng.get_int(10 * 60, 3 * 3600))
    else:
        last_logon = _ms(now, rng.get_int(20 * 60, 3 * DAY))
    if extra.get("builtin"):
        created = 92 * DAY
    elif username == "e.vogel":
        created = 2 * DAY + 5 * 3600
    else:
        created = rng.get_int(85, 91) * DAY
    locked = bool(extra.get("locked"))
    home = bool(extra.get("home"))

    # the details (Core: userDetails()), with their own generator
    rng = Rng("ad:user-details:" + username)
    password_set = created if username == "e.vogel" else min(created, rng.get_int(3, 170) * DAY)
    changed = 9 * 3600 if locked else rng.get_int(1, 20) * DAY
    bad = 5 if locked else (1 if rng.get_int(0, 9) == 0 else 0)
    return {
        "id": user_id(username), "username": username, "upn": f"{username}@{REALM}", "display_name": display,
        "given_name": given, "surname": surname, "email": f"{username}@muster.example" if extra.get("email") else "",
        "description": description, "ou_path": ou, "enabled": enabled, "locked": locked,
        "must_change_password": bool(extra.get("must_change")),
        "password_never_expires": bool(extra.get("never_expires", username == "Administrator")), "expires_at": 0,
        "last_logon": last_logon, "rid": rid, "created_at": _ms(now, created), "changed_at": _ms(now, changed),
        "password_last_set": _ms(now, password_set), "bad_password_count": bad,
        "locked_at": _ms(now, 9 * 3600) if locked else 0, "profile_path": "",
        "home_directory": f"\\\\{FILE_SERVER}\\home\\{username}" if home else "", "home_drive": "H:" if home else "",
        "script_path": "logon.bat" if home else "", "primary_rid": 514 if username == "Guest" else 513,
    }


def users(now: int) -> list[dict]:
    out = [_user(now, *u) for u in SPECIAL_USERS]
    for i, person in enumerate(PEOPLE):
        username, given, surname, description, _groups = person[:5]
        extra = dict(person[5]) if len(person) > 5 else {}
        extra.update({"email": True, "home": True})
        out.append(_user(now, username, given, surname, description, "Benutzer", 1110 + i, extra))
    return out


def groups() -> list[dict]:
    def group(name, rid, scope, description, email, ou, builtin):
        return {"id": group_id(name), "name": name, "description": description, "email": email, "type": "security",
                "scope": scope, "ou_path": ou, "rid": rid,
                "sid": f"S-1-5-32-{rid}" if scope == "builtin_local" else f"{DOMAIN_SID}-{rid}", "builtin": builtin}
    out = [group(name, rid, "global", desc, email, "Gruppen", False) for name, (rid, desc, email) in GROUPS.items()]
    out += [group(name, rid, scope, desc, "", "Builtin" if in_builtin else "Users", True)
            for name, (rid, scope, desc, in_builtin) in BUILTIN_GROUPS.items()]
    out += [group(name, rid, scope, desc, "", "Users", False) for name, (rid, scope, desc) in DNS_GROUPS.items()]
    return out


def members() -> dict[str, list[str]]:
    """Direct (non-primary) members per group name as "u:"/"g:" references."""
    out = {name: list(refs) for name, refs in MEMBERS.items()}
    for person in PEOPLE:
        for g in person[4]:
            out.setdefault(g, []).append("u:" + person[0])
    return out


def computers(now: int) -> list[dict]:
    out = []
    for name, (ou, os_name, os_version, description, _ip, rid) in COMPUTERS.items():
        rng = Rng("ad:computer:" + name)
        if name in ("SRV-DC01", "SRV-FILE01"):
            last = rng.get_int(2 * 3600, 5 * DAY)
        elif name == "PC-TECHNIK2":
            last = 3 * 3600 + 1200
        else:
            last = rng.get_int(15 * 60, 4 * DAY)
        created = {"SRV-DC01": 92 * DAY, "SRV-FILE01": 91 * DAY, "PC-TECHNIK2": 4 * 3600}.get(name)
        if created is None:
            created = rng.get_int(60, 88) * DAY
        out.append({"id": computer_id(name), "name": name, "dns_hostname": f"{name.lower()}.{REALM}", "os": os_name,
                    "os_version": os_version, "description": description, "enabled": True,
                    "is_dc": ou == "Domain Controllers", "ou_path": ou, "last_logon": _ms(now, last),
                    "created_at": _ms(now, created), "rid": rid})
    return out


def _gpo_defs() -> dict:
    file = "\\\\" + FILE_SERVER
    intranet = "https://wiki.muster.example"
    netlogon = f"\\\\{REALM}\\NETLOGON\\"
    none = {"computer": 0, "user": 0, "extensions": []}

    def target(group: str, negate: bool = False) -> dict:
        return {"group": group, "not": negate}

    # name -> (links [(path, order, enforced, enabled)], status, (version computer, user), age in days,
    #          settings, preferences, other settings)
    return {
        "Default Domain Policy": ([("", 2, False, True)], "enabled", (6, 0), 92, {}, {},
                                  {"computer": 3, "user": 0, "extensions": ["Sicherheit"]}),
        "Default Domain Controllers Policy": ([("Domain Controllers", 1, False, True)], "enabled", (2, 0), 92, {}, {},
                                              {"computer": 11, "user": 0, "extensions": ["Sicherheit"]}),
        "Kennwortrichtlinie": ([("", 1, True, True)], "enabled", (9, 2), 41,
                               {"screen_lock_minutes": 10, "hide_last_username": True}, {},
                               {"computer": 7, "user": 0, "extensions": ["Sicherheit"]}),
        "Basisschutz Clients": ([("Computer", 1, False, True)], "user_disabled", (14, 0), 9, {
            "firewall_enabled": True, "defender_realtime": True, "defender_pua": True, "autorun_off": True,
            "llmnr_off": True, "netbios_off": True, "rdp_allow": True, "rdp_require_nla": True,
            "consumer_features_off": True, "telemetry_level": 1,
            "edge_homepage": intranet, "edge_startup_urls": intranet + "\nhttps://nextcloud.muster.example",
            "edge_password_manager_off": True,
            "logon_banner_title": "Muster GmbH – Hinweis zur Nutzung",
            "logon_banner_text": "Dieses Gerät ist nur für Beschäftigte der Muster GmbH bestimmt. Anmeldungen werden "
                                 "protokolliert. Bei Fragen: IT, Durchwahl -150.",
            "startup_scripts": [{"path": netlogon + "inventar.ps1",
                                 "parameters": "-Ziel " + file + "\\Allgemein\\IT\\Inventar"}],
        }, {"local-groups": [
            {"group": "administrators", "members": ["IT-Admins", "Domain Admins"], "remove_other_users": True,
             "remove_other_groups": False, "target": None, "age": 9},
            {"group": "remote_desktop_users", "members": ["IT-Admins"], "remove_other_users": False,
             "remove_other_groups": False, "target": None, "age": 30},
        ]}, none),
        "Windows Update": ([("Computer", 2, False, True), ("Server", 1, False, True)], "user_disabled", (5, 0), 63,
                           {"windows_update_mode": "auto", "windows_update_day": 0, "windows_update_hour": 12},
                           {}, none),
        "Energie Notebooks": ([("Computer/Notebooks", 1, False, True)], "user_disabled", (3, 0), 55,
                              {"display_off_ac_minutes": 15, "display_off_dc_minutes": 5, "sleep_ac_minutes": 60,
                               "sleep_dc_minutes": 20}, {}, none),
        "USB-Speicher sperren": ([("Computer/Arbeitsplätze", 1, False, False)], "enabled", (2, 0), 17,
                                 {"removable_storage_deny": True}, {}, none),
        "Netzlaufwerke": ([("Benutzer", 1, False, True)], "computer_disabled", (0, 8), 12, {}, {"drives": [
            {"letter": "G", "path": file + "\\Allgemein", "label": "Allgemein", "target": None, "age": 80},
            {"letter": "S", "path": file + "\\Scans", "label": "Scans", "target": None, "age": 80},
            {"letter": "B", "path": file + "\\Buchhaltung", "label": "Buchhaltung", "target": target("Buchhaltung"),
             "age": 79},
            {"letter": "T", "path": file + "\\Technik", "label": "Technik", "target": target("Technik"), "age": 12},
        ]}, none),
        "Laufwerke Vertrieb": ([("Benutzer", 2, False, True)], "enabled", (0, 4), 6, {}, {"drives": [
            {"letter": "V", "path": file + "\\Vertrieb", "label": "Vertrieb", "target": target("Vertrieb"), "age": 78},
            {"letter": "P", "path": file + "\\Vertrieb\\Preislisten", "label": "Preislisten",
             "target": target("Vertrieb"), "age": 6, "action": "replace"},
        ]}, none),
        "Drucker EG": ([("Benutzer", 3, False, True)], "enabled", (0, 3), 21, {}, {"printers": [
            {"path": file + "\\Drucker-EG", "default": True, "target": target("Technik", True), "age": 21},
            {"path": file + "\\Farbe-EG", "default": False, "target": None, "age": 70},
        ]}, none),
        "Drucker OG": ([("Benutzer", 4, False, True)], "enabled", (0, 2), 70, {}, {"printers": [
            {"path": file + "\\Drucker-OG", "default": True, "target": target("Technik"), "age": 70},
        ]}, none),
        "Desktop und Verknüpfungen": ([("Benutzer", 5, False, True)], "enabled", (0, 11), 2, {
            "wallpaper_path": netlogon + "hintergrund.jpg", "wallpaper_style": "fill", "deny_registry_tools": True,
            "logon_scripts": [{"path": netlogon + "logon.bat", "parameters": ""},
                              {"path": netlogon + "signatur.ps1", "parameters": ""}],
        }, {"shortcuts": [
            {"name": "Intranet", "target_type": "url", "target_path": intranet, "location": "desktop",
             "target": None, "age": 75},
            {"name": "Nextcloud", "target_type": "url", "target_path": "https://nextcloud.muster.example",
             "location": "desktop", "target": None, "age": 75},
            {"name": "Passwort-Tresor", "target_type": "url", "target_path": "https://vault.muster.example",
             "location": "desktop", "target": None, "age": 40},
            {"name": "Allgemein", "target_type": "file", "target_path": file + "\\Allgemein", "location": "desktop",
             "target": None, "age": 75},
            {"name": "Paperless", "target_type": "url", "target_path": "https://paperless.muster.example",
             "location": "start_menu", "target": target("Buchhaltung"), "age": 2},
            {"name": "Gitea", "target_type": "url", "target_path": "https://git.muster.example",
             "location": "start_menu", "target": target("Technik"), "age": 33},
            {"name": "Status der Dienste", "target_type": "url", "target_path": "https://status.muster.example",
             "location": "start_menu", "target": None, "age": 33},
        ]}, none),
    }


def gpos(now: int) -> list[dict]:
    """GPOs with links, times, settings (API keys) and preference items (API shape plus uid, changed_at)."""
    out = []
    for name, (links, status, (vc, vu), age, settings, prefs, other) in _gpo_defs().items():
        rng = Rng("ad:gpo:" + name)
        builtin = name.startswith("Default Domain")
        created = max(age, 92 if builtin else rng.get_int(age, 88))
        changed = age * DAY - rng.get_int(0, 6 * 3600)
        items = {}
        for kind in ("drives", "local-groups", "printers", "shortcuts"):
            items[kind] = []
            for i, item in enumerate(prefs.get(kind, [])):
                item = dict(item)
                item["uid"] = "{" + ident(f"gpp:{name}:{kind}:{i}").upper() + "}"
                item["changed_at"] = _ms(now, item.pop("age") * DAY + i * 300)
                items[kind].append(item)
        out.append({"id": gpo_id(name), "name": name, "status": status, "builtin": builtin,
                    "created_at": _ms(now, created * DAY), "changed_at": _ms(now, changed),
                    "version": {"computer": vc, "user": vu}, "links": links, "settings": settings, "prefs": items,
                    "other": other})
    return out


def dns_records() -> dict[str, list[tuple]]:
    """zone -> [(name, type, value, ttl, priority, weight, port, dynamic)]"""
    dc = f"{DC_HOST}.{REALM}"
    msdcs = "_msdcs." + REALM

    def srv(name: str, port: int) -> tuple:
        return (name, "SRV", dc, 900, 0, 100, port, False)

    zone = [
        (REALM, "SOA", dc, 3600, 0, 0, 0, False),
        (REALM, "NS", dc, 900, 0, 0, 0, False),
        (REALM, "A", DC_IP, 900, 0, 0, 0, False),
        (dc, "A", DC_IP, 900, 0, 0, 0, False),
        ("DomainDnsZones." + REALM, "A", DC_IP, 900, 0, 0, 0, False),
        ("ForestDnsZones." + REALM, "A", DC_IP, 900, 0, 0, 0, False),
        srv("_ldap._tcp." + REALM, 389),
        srv("_kerberos._tcp." + REALM, 88),
        srv("_kerberos._udp." + REALM, 88),
        srv("_kpasswd._tcp." + REALM, 464),
        srv("_kpasswd._udp." + REALM, 464),
        srv("_gc._tcp." + REALM, 3268),
        srv("_ldap._tcp.Default-First-Site-Name._sites." + REALM, 389),
        srv("_kerberos._tcp.Default-First-Site-Name._sites." + REALM, 88),
        srv("_gc._tcp.Default-First-Site-Name._sites." + REALM, 3268),
        ("nas01." + REALM, "A", "192.168.10.20", 3600, 0, 0, 0, False),
        ("drucker-eg." + REALM, "A", "192.168.10.40", 3600, 0, 0, 0, False),
        ("drucker-og." + REALM, "A", "192.168.10.41", 3600, 0, 0, 0, False),
        ("pk95." + REALM, "A", "192.168.10.5", 3600, 0, 0, 0, False),
        ("intranet." + REALM, "CNAME", "wiki.muster.example", 3600, 0, 0, 0, False),
        (REALM, "TXT", "Muster GmbH Active Directory, Ansprechpartner it@muster.example", 3600, 0, 0, 0, False),
    ]
    for name, (_ou, _os, _v, _d, ip, _rid) in COMPUTERS.items():
        if name == "SRV-DC01":
            continue
        # clients register themselves (dynamic); the file server's record came with the domain join
        file_server = name == FILE_SERVER.upper()
        zone.append((f"{name.lower()}.{REALM}", "A", ip, 900 if file_server else 1200, 0, 0, 0, not file_server))
    return {
        msdcs: [
            (msdcs, "SOA", dc, 3600, 0, 0, 0, False),
            (msdcs, "NS", dc, 900, 0, 0, 0, False),
            (f"{ident('dsa:' + DC_HOST)}.{msdcs}", "CNAME", dc, 900, 0, 0, 0, False),
            ("gc." + msdcs, "A", DC_IP, 900, 0, 0, 0, False),
            srv("_ldap._tcp.dc." + msdcs, 389),
            srv("_kerberos._tcp.dc." + msdcs, 88),
            srv("_ldap._tcp.pdc." + msdcs, 389),
            srv("_ldap._tcp.gc." + msdcs, 3268),
            srv(f"_ldap._tcp.{ident('domain-guid')}.domains.{msdcs}", 389),
            srv("_ldap._tcp.Default-First-Site-Name._sites.dc." + msdcs, 389),
            srv("_kerberos._tcp.Default-First-Site-Name._sites.dc." + msdcs, 88),
        ],
        REALM: zone,
    }


def scripts(now: int) -> list[dict]:
    """NETLOGON scripts: name, content (CRLF line ends, as on the share), changed_at."""
    def crlf(lines: list[str]) -> str:
        return "\r\n".join(lines)

    return [
        {"name": "inventar.ps1", "changed_at": _ms(now, 9 * DAY + 4000), "content": crlf([
            '# Startskript (GPO "Basisschutz Clients"): schreibt die Eckdaten des Rechners',
            "# in die Inventarliste der IT. Läuft als SYSTEM beim Start.",
            "param([string]$Ziel = '\\\\srv-file01\\Allgemein\\IT\\Inventar')",
            "",
            "$os  = Get-CimInstance Win32_OperatingSystem",
            "$cs  = Get-CimInstance Win32_ComputerSystem",
            "$bios = Get-CimInstance Win32_BIOS",
            "",
            "[pscustomobject]@{",
            "    Rechner    = $env:COMPUTERNAME",
            "    Hersteller = $cs.Manufacturer",
            "    Modell     = $cs.Model",
            "    Seriennr   = $bios.SerialNumber",
            '    Windows    = "$($os.Caption) $($os.Version)"',
            "    RAM_GB     = [math]::Round($cs.TotalPhysicalMemory / 1GB)",
            "    Stand      = Get-Date -Format 'yyyy-MM-dd HH:mm'",
            '} | Export-Csv -Path (Join-Path $Ziel "$env:COMPUTERNAME.csv") -NoTypeInformation -Encoding UTF8',
        ])},
        {"name": "logon.bat", "changed_at": _ms(now, 34 * DAY + 7200), "content": crlf([
            "@echo off",
            "rem Anmeldeskript der Muster GmbH",
            "rem Netzlaufwerke und Drucker kommen per Gruppenrichtlinie, hier nur der Rest.",
            "",
            "rem Persönliches Laufwerk H: (falls die Richtlinie noch nicht gegriffen hat)",
            "if not exist H:\\ net use H: \\\\srv-file01\\home\\%USERNAME% /persistent:yes >nul 2>&1",
            "",
            "rem Uhrzeit vom Domänencontroller holen",
            "net time \\\\srv-dc01 /set /yes >nul 2>&1",
            "",
            "rem Anmeldung protokollieren",
            "echo %DATE% %TIME% %USERNAME% an %COMPUTERNAME% >> "
            "\\\\srv-file01\\Allgemein\\IT\\Anmeldungen\\%USERNAME%.log",
        ])},
        {"name": "signatur.ps1", "changed_at": _ms(now, 21 * DAY + 3000), "content": crlf([
            "# Anmeldeskript: E-Mail-Signatur aus den AD-Daten des Benutzers erzeugen",
            "$sys  = New-Object -ComObject 'ADSystemInfo'",
            "$user = [adsi]\"LDAP://$($sys.GetType().InvokeMember('UserName', 'GetProperty', $null, $sys, $null))\"",
            "",
            "$name    = $user.displayName",
            "$titel   = $user.description",
            "$mail    = $user.mail",
            "$ordner  = Join-Path $env:APPDATA 'Microsoft\\Signatures'",
            "New-Item -ItemType Directory -Force -Path $ordner | Out-Null",
            "",
            '@"',
            "Mit freundlichen Grüßen",
            "$name",
            "$titel",
            "",
            "Muster GmbH · Musterstraße 1 · 12345 Musterstadt",
            "$mail · www.muster.example",
            "\"@ | Set-Content -Path (Join-Path $ordner 'Muster GmbH.txt') -Encoding UTF8",
        ])},
        {"name": "vertrieb.cmd", "changed_at": _ms(now, 63 * DAY), "content": crlf([
            "@echo off",
            "rem Zusatz für den Vertrieb: aktuelle Preislisten lokal spiegeln (für unterwegs)",
            "robocopy \\\\srv-file01\\Vertrieb\\Preislisten \"%USERPROFILE%\\Preislisten\" /MIR /R:1 /W:1 /NP /NFL "
            "/NDL >nul",
        ])},
    ]


def last_dbcheck(now: float) -> int:
    """Start (ms) of the daily check at 03:30 local time, last night."""
    lt = time.localtime(now)
    at = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 3, 30, 0, 0, 0, -1))
    if at > now:
        lt = time.localtime(now - DAY)
        at = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 3, 30, 0, 0, 0, -1))
    return int(at * 1000)

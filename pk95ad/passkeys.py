"""Passkeys of the standalone web interface (ui-kit README → Passkeys, docs/design.md → Web interface).

The relying party is PK95_UI_URL, the HTTPS address of the interface: its host is the RP id, its origin the one
origin a browser may sign in from. Without it, over plain HTTP, or without the Python module webauthn
(py_webauthn), passkeys are off and ui.py answers 404 on every passkey path with the reason.

The credentials of the one interface user live in <data dir>/ui-passkeys.json (mode 0600, atomic writes): id,
public key, sign count, transports, AAGUID, name, created_at, last_used_at, plus a stable random user handle.
Keys, challenges and credentials are never logged.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
import warnings
from urllib.parse import urlsplit

from . import aaguids
from .store import load_json, save_json

log = logging.getLogger("pk95ad.ui")

RP_NAME = "PK95 AD"
STORE_FILE = "ui-passkeys.json"
NAME_MAX = 60
MAX_PASSKEYS = 50
TIMEOUT_MS = 120000                 # the browser dialog; the challenge itself expires after ui.CHALLENGE_TTL
TRANSPORTS = {"usb", "nfc", "ble", "smart-card", "internal", "cable", "hybrid"}

OFF_NO_URL = ("Passkeys sind hier nicht eingerichtet: PK95 AD braucht dafür die HTTPS-Adresse der Oberfläche "
              "(PK95_UI_URL).")
OFF_NOT_HTTPS = "Passkeys sind hier nicht eingerichtet: PK95_UI_URL muss eine Adresse mit https:// sein."
OFF_BAD_URL = ("Passkeys sind hier nicht eingerichtet: PK95_UI_URL ist keine gültige Adresse "
               "(z. B. https://ad.example.com).")
OFF_NO_MODULE = "Passkeys sind hier nicht verfügbar: Das Python-Modul webauthn fehlt."


class PasskeyError(Exception):
    """A rejected request: the message (German) goes to the browser as {"error": …} with 422."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def relying_party(url: str) -> tuple[str, str]:
    """(rp id, origin) of PK95_UI_URL; ValueError with the German reason when it cannot carry passkeys."""
    url = (url or "").strip()
    if not url:
        raise ValueError(OFF_NO_URL)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
    except ValueError:
        raise ValueError(OFF_BAD_URL) from None
    if parts.scheme.lower() != "https":
        raise ValueError(OFF_NOT_HTTPS if parts.scheme.lower() == "http" else OFF_BAD_URL)
    if (not host or parts.username is not None or parts.password is not None or parts.query or parts.fragment
            or parts.path not in ("", "/")):
        raise ValueError(OFF_BAD_URL)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(OFF_BAD_URL)  # an IP address cannot be a relying party id
    origin = "https://" + host + (f":{port}" if port not in (None, 443) else "")
    return host, origin


def load_webauthn():
    """The webauthn module, or None when it is missing (passkeys off)."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # deprecation notes of cryptography about algorithms we never use
            import webauthn  # noqa: F401 - python3-webauthn 2.2.0 in the image (Dockerfile)
            from webauthn.helpers import structs
    except ImportError:
        return None
    return webauthn, structs


class PasskeyStore:
    """The JSON file of the one interface user."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> dict:
        data = load_json(self.path, {})
        if not isinstance(data, dict):
            data = {}
        items = data.get("credentials")
        data["credentials"] = [c for c in items if isinstance(c, dict) and c.get("id")] if isinstance(items, list) else []
        return data

    def user_handle(self) -> bytes:
        """Stable and random, created with the first registration options."""
        with self._lock:
            data = self._load()
            handle = data.get("user_handle")
            if not isinstance(handle, str) or not handle:
                handle = b64url(secrets.token_bytes(32))
                data["user_handle"] = handle
                save_json(self.path, data)
            return unb64url(handle)

    def stored_handle(self) -> bytes | None:
        handle = self._load().get("user_handle")
        return unb64url(handle) if isinstance(handle, str) and handle else None

    def credentials(self) -> list[dict]:
        return self._load()["credentials"]

    def find(self, cred_id: str) -> dict | None:
        for c in self.credentials():
            if c["id"] == cred_id:
                return c
        return None

    def add(self, entry: dict) -> None:
        with self._lock:
            data = self._load()
            if any(c["id"] == entry["id"] for c in data["credentials"]):
                raise PasskeyError("Diesen Passkey gibt es hier schon.")
            if len(data["credentials"]) >= MAX_PASSKEYS:
                raise PasskeyError(f"Es gehen höchstens {MAX_PASSKEYS} Passkeys.")
            data["credentials"].append(entry)
            save_json(self.path, data)

    def used(self, cred_id: str, sign_count: int, when: int) -> None:
        with self._lock:
            data = self._load()
            for c in data["credentials"]:
                if c["id"] == cred_id:
                    c["sign_count"] = sign_count
                    c["last_used_at"] = when
            save_json(self.path, data)

    def remove(self, cred_id: str) -> bool:
        with self._lock:
            data = self._load()
            kept = [c for c in data["credentials"] if c["id"] != cred_id]
            if len(kept) == len(data["credentials"]):
                return False
            data["credentials"] = kept
            save_json(self.path, data)
            return True


def clean_name(value) -> str:
    """The name of a passkey: 1–60 characters, no control characters."""
    if not isinstance(value, str):
        raise PasskeyError("Bitte gib dem Passkey einen Namen (1 bis 60 Zeichen).")
    name = " ".join(value.split())
    if not name or len(name) > NAME_MAX or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise PasskeyError("Bitte gib dem Passkey einen Namen (1 bis 60 Zeichen).")
    return name


def public(entry: dict) -> dict:
    """The answer of GET /account/passkeys for one credential (no key material)."""
    return {"id": entry["id"], "name": entry.get("name", ""), "authenticator": aaguids.name(entry.get("aaguid", "")),
            "created_at": int(entry.get("created_at") or 0), "last_used_at": int(entry.get("last_used_at") or 0)}


class Passkeys:
    """WebAuthn with py_webauthn for one relying party (PK95_UI_URL) and the store in the data volume."""

    def __init__(self, rp_id: str, origin: str, store: PasskeyStore, lib):
        self.rp_id = rp_id
        self.origin = origin
        self.store = store
        self.webauthn, self.structs = lib

    def _options(self, opts) -> dict:
        return json.loads(self.webauthn.options_to_json(opts))

    def _descriptors(self):
        s = self.structs
        out = []
        for c in self.store.credentials():
            transports = [s.AuthenticatorTransport(t) for t in c.get("transports", []) if t in TRANSPORTS]
            out.append(s.PublicKeyCredentialDescriptor(id=unb64url(c["id"]), transports=transports or None))
        return out

    # sign-in

    def login_options(self) -> tuple[dict, bytes]:
        """Discoverable credentials: allowCredentials stays empty, the browser offers what it has for the RP id."""
        opts = self.webauthn.generate_authentication_options(
            rp_id=self.rp_id, timeout=TIMEOUT_MS, allow_credentials=[],
            user_verification=self.structs.UserVerificationRequirement.PREFERRED)
        return self._options(opts), opts.challenge

    def verify_login(self, credential, challenge: bytes) -> dict:
        """The stored entry of the credential that signed the challenge (sign count and last use updated)."""
        if not isinstance(credential, dict) or not isinstance(credential.get("id"), str):
            raise PasskeyError("Die Antwort des Passkeys ist unvollständig.")
        entry = self.store.find(credential["id"])
        if entry is None:
            raise PasskeyError("Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege "
                               "ihn neu an.")
        handle = (credential.get("response") or {}).get("userHandle") if isinstance(credential.get("response"), dict) else None
        if handle:
            stored = self.store.stored_handle()
            try:
                given = unb64url(handle) if isinstance(handle, str) else b""
            except ValueError:
                given = b""
            if stored is None or not secrets.compare_digest(given, stored):
                raise PasskeyError("Dieser Passkey gehört nicht zu diesem Konto.")
        try:
            verified = self.webauthn.verify_authentication_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origin, credential_public_key=unb64url(entry["public_key"]),
                credential_current_sign_count=int(entry.get("sign_count") or 0), require_user_verification=False)
        except Exception as exc:  # noqa: BLE001 - every failure of the library is a rejected passkey
            log.warning("passkey sign-in rejected (%s)", type(exc).__name__)
            raise PasskeyError("Der Passkey ließ sich nicht prüfen. Bitte versuche es noch einmal.") from None
        when = int(time.time())
        self.store.used(entry["id"], int(verified.new_sign_count), when)
        entry["sign_count"], entry["last_used_at"] = int(verified.new_sign_count), when
        return entry

    # adding

    def register_options(self, user: str) -> tuple[dict, bytes]:
        s = self.structs
        opts = self.webauthn.generate_registration_options(
            rp_id=self.rp_id, rp_name=RP_NAME, user_name=user, user_id=self.store.user_handle(),
            user_display_name=user, timeout=TIMEOUT_MS,
            attestation=s.AttestationConveyancePreference.NONE,
            authenticator_selection=s.AuthenticatorSelectionCriteria(
                resident_key=s.ResidentKeyRequirement.REQUIRED,
                user_verification=s.UserVerificationRequirement.PREFERRED),
            exclude_credentials=self._descriptors())
        return self._options(opts), opts.challenge

    def verify_register(self, credential, challenge: bytes, name: str) -> dict:
        if not isinstance(credential, dict):
            raise PasskeyError("Die Antwort des Passkeys ist unvollständig.")
        try:
            verified = self.webauthn.verify_registration_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                expected_origin=self.origin, require_user_verification=False)
        except Exception as exc:  # noqa: BLE001
            log.warning("passkey registration rejected (%s)", type(exc).__name__)
            raise PasskeyError("Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.") from None
        response = credential.get("response") if isinstance(credential.get("response"), dict) else {}
        transports = response.get("transports") if isinstance(response.get("transports"), list) else []
        entry = {
            "id": b64url(verified.credential_id),
            "public_key": b64url(verified.credential_public_key),
            "sign_count": int(verified.sign_count),
            "transports": sorted({t for t in transports if t in TRANSPORTS}),
            "aaguid": str(verified.aaguid or ""),
            "name": name,
            "created_at": int(time.time()),
            "last_used_at": 0,
        }
        self.store.add(entry)
        return entry


def setup(url: str, data_dir: str) -> tuple[Passkeys | None, str]:
    """(Passkeys, "") or (None, the German reason they are off); logs once why they are off."""
    try:
        rp_id, origin = relying_party(url)
    except ValueError as exc:
        if (url or "").strip():
            log.warning("web interface: no passkeys, PK95_UI_URL must be an https:// address with a host name")
        return None, str(exc)
    lib = load_webauthn()
    if lib is None:
        log.warning("web interface: no passkeys, the Python module webauthn is missing")
        return None, OFF_NO_MODULE
    return Passkeys(rp_id, origin, PasskeyStore(os.path.join(data_dir, STORE_FILE)), lib), ""

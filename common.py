"""Shared helpers for the Proton Pass <-> Bitwarden sync scripts.

Standard library only. Passwords are compared in-process by the scripts
and never printed by anything in here.
"""

import json
import sys
import zipfile
from datetime import datetime
from urllib.parse import urlparse

FLAG = "[DUPLICATE? different passwords]"


def place(url):
    """host:port (www. stripped) or Android package name, else None."""
    if not url:
        return None
    if "://" not in url:
        url = "https://" + url
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower().removeprefix("www.")
        port = p.port
    except ValueError:  # e.g. invalid or out-of-range port
        return None
    if not host:
        return None
    return f"{host}:{port}" if port else host


def bw_epoch(item):
    """Bitwarden revisionDate as a unix epoch (0 when missing)."""
    ts = item.get("revisionDate")
    if not ts:
        return 0
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def bw_keys(item):
    """All (place, username) keys for one Bitwarden login item."""
    login = item.get("login") or {}
    user = (login.get("username") or "").lower()
    places = {place(u.get("uri")) for u in login.get("uris") or []} - {None}
    if not places:
        # No URI: only group with same-named items
        places = {"name:" + (item.get("name") or "?").strip().lower()}
    return {(p, user) for p in places}


def pass_keys(item):
    """All (place, username) keys for one Proton Pass login item."""
    idata = item.get("data", {})
    content = idata.get("content") or {}
    users = {u.lower() for u in
             (content.get("itemUsername"), content.get("itemEmail")) if u}
    if not users:
        users = {""}
    apps = ((idata.get("platformSpecific") or {}).get("android") or {}).get(
        "allowedApps") or []
    places = ({place(u) for u in content.get("urls") or []} |
              {a.get("packageName", "").lower() for a in apps}) - {None, ""}
    if not places:
        # No URL or app package: only group with same-named items
        name = (idata.get("metadata") or {}).get("name", "?")
        places = {"name:" + name.strip().lower()}
    return {(p, u) for p in places for u in users}


def bw_nonlogin_sig(item):
    """Comparable signature for a Bitwarden note/card, else None.

    Used to recognize a note or card that already exists on the other
    side, so re-running a diff doesn't re-import it. Notes match on
    (name, note text), cards on (name, card number).
    """
    if item.get("type") == 2:
        return ("note", item.get("name") or "", item.get("notes") or "")
    if item.get("type") == 3:
        number = (item.get("card") or {}).get("number") or ""
        return ("card", item.get("name") or "", number)
    return None


def pass_nonlogin_sig(item):
    """Comparable signature for a Proton Pass note/creditCard, else None."""
    idata = item.get("data", {})
    meta = idata.get("metadata") or {}
    if idata.get("type") == "note":
        return ("note", meta.get("name") or "", meta.get("note") or "")
    if idata.get("type") == "creditCard":
        number = (idata.get("content") or {}).get("number") or ""
        return ("card", meta.get("name") or "", number)
    return None


def load_bw_export(path):
    """Load an unencrypted Bitwarden .json export (exits if encrypted)."""
    with open(path) as f:
        bw = json.load(f)
    if bw.get("encrypted"):
        sys.exit("Bitwarden export is encrypted - re-export as plain .json")
    return bw


def load_pass_export(path):
    """Load a Proton Pass export: the zip itself, or its data.json."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            inner = next(n for n in z.namelist() if n.endswith("data.json"))
            with z.open(inner) as f:
                return json.load(f)
    with open(path) as f:
        return json.load(f)

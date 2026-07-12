#!/usr/bin/env python3
"""Diff a Bitwarden export against a Proton Pass export.

Writes a Bitwarden-format JSON containing only the items that are missing
from Proton Pass (or newer in Bitwarden on password conflicts), ready to
import into Proton Pass (Settings -> Import -> Bitwarden).

Matching key for logins: (place, username), where "place" is the URL's
host:port (www. stripped) or an Android app package name, and the
username matches against both Pass itemUsername and itemEmail.

Rules:
- missing from Pass                     -> kept
- identical password already in Pass    -> skipped
- different password, Bitwarden newer   -> kept, name prefixed [CONFLICT]
- different password, Pass newer        -> skipped, listed in the report
- only matches Pass trash               -> skipped (deleted on purpose),
                                           listed in the report
- non-login items (notes, cards, ...)   -> kept for manual review

Passwords are compared in-process and never printed.

Usage:
    python bw_protonpass_diff.py bitwarden.json data.json -o import_me.json

Exports:
- Bitwarden: Tools -> Export vault -> .json (unencrypted)
- Proton Pass: Settings -> Export -> JSON, unzip and use data.json
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse


def place(url):
    """host:port (www. stripped) or Android package name, else None."""
    if not url:
        return None
    if "://" not in url:
        url = "https://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower().removeprefix("www.")
    if not host:
        return None
    return f"{host}:{p.port}" if p.port else host


def pass_login_keys(item):
    """All (place, username) keys for one Proton Pass login item."""
    idata = item.get("data", {})
    content = idata.get("content", {})
    users = {u.lower() for u in
             (content.get("itemUsername"), content.get("itemEmail")) if u}
    if not users:
        users = {""}
    apps = (idata.get("platformSpecific", {}) or {}).get(
        "android", {}).get("allowedApps", []) or []
    places = ({place(u) for u in content.get("urls", []) or []} |
              {a.get("packageName", "").lower() for a in apps}) - {None, ""}
    if not places:
        name = idata.get("metadata", {}).get("name", "?")
        places = {"name:" + name.strip().lower()}
    return {(p, u) for p in places for u in users}


def load_pass_logins(path):
    """Return {(place, username): (password, modify_epoch, trashed)}.

    Active items (state == 1) always take precedence over trashed ones;
    within the same state the newest modifyTime wins.
    """
    with open(path) as f:
        data = json.load(f)

    logins = {}
    n = 0
    for vault in data.get("vaults", {}).values():
        for item in vault.get("items", []):
            if item.get("data", {}).get("type") != "login":
                continue
            n += 1
            trashed = item.get("state") != 1
            password = item["data"].get("content", {}).get("password", "")
            mtime = item.get("modifyTime", 0)
            for key in pass_login_keys(item):
                prev = logins.get(key)
                if prev and not prev[2] and trashed:
                    continue  # never let trash shadow an active item
                if prev and prev[2] == trashed and mtime < prev[1]:
                    continue  # same state: keep the newest
                logins[key] = (password, mtime, trashed)
    return logins, n


def bw_keys(item):
    """All (place, username) keys for one Bitwarden login item."""
    login = item.get("login") or {}
    user = (login.get("username") or "").lower()
    places = {place(u.get("uri")) for u in login.get("uris") or []} - {None}
    if not places:
        places = {"name:" + (item.get("name") or "?").strip().lower()}
    return [(p, user) for p in places]


def bw_epoch(item):
    ts = item.get("revisionDate")
    if not ts:
        return 0
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bitwarden_json", help="unencrypted Bitwarden .json export")
    ap.add_argument("protonpass_json", help="data.json from a Proton Pass export zip")
    ap.add_argument("-o", "--output", default="bw_missing.json")
    args = ap.parse_args()

    pass_logins, pass_count = load_pass_logins(args.protonpass_json)
    if pass_count == 0:
        sys.exit("Found 0 logins in the Proton Pass export - wrong file?")

    with open(args.bitwarden_json) as f:
        bw = json.load(f)
    if bw.get("encrypted"):
        sys.exit("Bitwarden export is encrypted - re-export as plain .json")

    keep, identical, pass_newer, trash_only = [], 0, [], []
    for item in bw.get("items", []):
        if item.get("deletedDate"):
            continue
        if item.get("type") != 1:  # non-logins: keep for manual review
            keep.append(item)
            continue

        # Prefer a match against an active Pass item over a trashed one
        matches = [pass_logins[k] for k in bw_keys(item) if k in pass_logins]
        match = next((m for m in matches if not m[2]),
                     matches[0] if matches else None)
        if match is None:
            keep.append(item)
            continue

        password, mtime, trashed = match
        name = item.get("name", "?")
        if trashed:
            trash_only.append(name)  # deleted in Pass on purpose
        elif password == ((item.get("login") or {}).get("password") or ""):
            identical += 1
        elif bw_epoch(item) > mtime:
            item["name"] = f"[CONFLICT, Bitwarden newer] {name}"
            keep.append(item)
        else:
            pass_newer.append(name)

    out = {"encrypted": False,
           "folders": bw.get("folders", []),
           "items": keep}
    with open(args.output, "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

    print(f"Kept {len(keep)} items -> {args.output}")
    print(f"Skipped {identical} identical logins already in Pass")
    if pass_newer:
        print(f"Skipped {len(pass_newer)} conflicts where Pass is newer:")
        for name in pass_newer:
            print(f"  - {name}")
    if trash_only:
        print(f"Skipped {len(trash_only)} that only match the Pass trash "
              f"(deleted on purpose?):")
        for name in trash_only:
            print(f"  - {name}")


if __name__ == "__main__":
    main()

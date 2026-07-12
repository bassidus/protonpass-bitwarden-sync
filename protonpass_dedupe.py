#!/usr/bin/env python3
"""Remove duplicate items from a Proton Pass export.

Reads a Proton Pass export (the zip itself, or the data.json inside it)
and writes a new import-ready zip with all vaults merged into one and
duplicates removed.

Groups logins by (place, username), where "place" is the URL's host:port
(www. stripped) or an Android app package name, and the username is
either of itemUsername/itemEmail. Groups sharing any key are merged, so
an item with several URLs can bridge two groups. Trashed items are
dropped (deleted on purpose stays deleted).

Rules:
- duplicate logins, identical passwords  -> only the newest is kept
- duplicate logins, DIFFERENT passwords  -> all kept, older ones get a
                                            "[DUPLICATE? different passwords]"
                                            name prefix for manual review
- non-logins with identical content      -> only the newest is kept

Import the result via Settings -> Import -> Provider: Proton Pass, after
wiping the existing vaults. Note that passkeys are not restored by
import - re-register those manually. Passwords are compared in-process
and never printed.

Usage:
    python protonpass_dedupe.py "Proton Pass_export_....zip" -o protonpass_clean.zip
    python protonpass_dedupe.py data.json --dry-run
"""

import argparse
import copy
import json
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlparse

FLAG = "[DUPLICATE? different passwords]"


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


def keys(item):
    """All (place, username) keys for one login item."""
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
        # No URL or app package: only group with same-named items
        name = idata.get("metadata", {}).get("name", "?")
        places = {"name:" + name.strip().lower()}
    return {(p, u) for p in places for u in users}


def load(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            inner = next(n for n in z.namelist() if n.endswith("data.json"))
            with z.open(inner) as f:
                return json.load(f)
    with open(path) as f:
        return json.load(f)


def day(epoch):
    if not epoch:
        return "?"
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("export", help="Proton Pass export zip, or its data.json")
    ap.add_argument("-o", "--output", default="protonpass_clean.zip")
    ap.add_argument("--dry-run", action="store_true",
                    help="only print the report, write nothing")
    args = ap.parse_args()

    data = load(args.export)

    logins, others, trashed = [], [], 0
    for vault in data.get("vaults", {}).values():
        for item in vault.get("items", []):
            if item.get("state") != 1:
                trashed += 1
            elif item.get("data", {}).get("type") == "login":
                logins.append(item)
            else:
                others.append(item)

    # Union-find over shared (place, username) keys
    parent = list(range(len(logins)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    key_owner = {}
    for i, item in enumerate(logins):
        for key in keys(item):
            j = key_owner.setdefault(key, i)
            parent[find(i)] = find(j)

    groups = {}
    for i in range(len(logins)):
        groups.setdefault(find(i), []).append(logins[i])

    def name_of(item):
        return item.get("data", {}).get("metadata", {}).get("name", "?")

    kept, removed, flagged = [], 0, 0
    for g in sorted(groups.values(),
                    key=lambda g: min(name_of(i).lower() for i in g)):
        g.sort(key=lambda i: i.get("modifyTime", 0), reverse=True)
        if len(g) == 1:
            kept.append(g[0])
            continue
        passwords = {i["data"].get("content", {}).get("password", "") for i in g}
        names = ", ".join(f"{name_of(i)} ({day(i.get('modifyTime', 0))})" for i in g)
        if len(passwords) == 1:
            kept.append(g[0])
            removed += len(g) - 1
            print(f"dedup  {names}  -> keeping newest")
        else:
            for n, item in enumerate(g):
                item = copy.deepcopy(item)
                if n > 0:
                    meta = item["data"]["metadata"]
                    meta["name"] = f"{FLAG} {meta['name']}"
                    flagged += 1
                kept.append(item)
            print(f"REVIEW {names}  -> different passwords, all kept & flagged")

    login_count = len(kept)

    # Non-logins: drop exact-content duplicates, keep newest
    seen = {}
    for item in others:
        seen.setdefault(json.dumps(item["data"], sort_keys=True), []).append(item)
    for g in seen.values():
        g.sort(key=lambda i: i.get("modifyTime", 0), reverse=True)
        kept.append(g[0])
        if len(g) > 1:
            removed += len(g) - 1
            print(f"dedup  {name_of(g[0])} (x{len(g)}, non-login)"
                  f"  -> keeping newest")

    print(f"\n{login_count} logins and {len(kept) - login_count} other items kept; "
          f"{removed} duplicates and {trashed} trashed items removed; "
          f"{flagged} flagged '{FLAG}'")

    if args.dry_run:
        print("Dry run - nothing written")
        return
    vault_ids = list(data.get("vaults", {}))
    out = {
        "version": data.get("version"),
        "userId": data.get("userId"),
        "encrypted": False,
        "vaults": {
            vault_ids[0] if vault_ids else "vault": {
                "name": "Personal",
                "description": "",
                "display": {"color": 0, "icon": 0},
                "items": kept,
            }
        },
    }
    with zipfile.ZipFile(args.output, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("Proton Pass/data.json", json.dumps(out, ensure_ascii=False))
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()

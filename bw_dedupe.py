#!/usr/bin/env python3
"""Remove duplicate items from a Bitwarden export.

Groups logins by (place, username), where "place" is the URL's host:port
(www. stripped) or an Android app package name (androidapp:// URIs).
Groups sharing any key are merged, so an item with several URLs can
bridge two groups. Items in the Bitwarden trash (deletedDate) are dropped.

Rules:
- duplicate logins, identical passwords  -> only the newest is kept
- duplicate logins, DIFFERENT passwords  -> all kept, older ones get a
                                            "[DUPLICATE? different passwords]"
                                            name prefix for manual review
- non-logins with identical content      -> only the newest is kept
                                            (ids/dates ignored when comparing)

The output is a Bitwarden-format JSON you can import back (after wiping
the vault) into Bitwarden or Proton Pass. Passwords are compared
in-process and never printed.

Usage:
    python bw_dedupe.py bitwarden.json -o bitwarden_clean.json
    python bw_dedupe.py bitwarden.json --dry-run
"""

import argparse
import copy
import json
import sys
from datetime import datetime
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


def epoch(item):
    ts = item.get("revisionDate")
    if not ts:
        return 0
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def keys(item):
    """All (place, username) keys for one login item."""
    login = item.get("login") or {}
    user = (login.get("username") or "").lower()
    places = {place(u.get("uri")) for u in login.get("uris") or []} - {None}
    if not places:
        # No URI: only group with same-named items
        places = {"name:" + (item.get("name") or "?").strip().lower()}
    return {(p, user) for p in places}


def normalized(item):
    """Item content with ids and timestamps stripped, for equality checks."""
    d = copy.deepcopy(item)
    for k in ("id", "folderId", "organizationId", "collectionIds",
              "revisionDate", "creationDate", "deletedDate"):
        d.pop(k, None)
    return json.dumps(d, sort_keys=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bitwarden_json", help="unencrypted Bitwarden .json export")
    ap.add_argument("-o", "--output", default="bitwarden_clean.json")
    ap.add_argument("--dry-run", action="store_true",
                    help="only print the report, write nothing")
    args = ap.parse_args()

    with open(args.bitwarden_json) as f:
        bw = json.load(f)
    if bw.get("encrypted"):
        sys.exit("Bitwarden export is encrypted - re-export as plain .json")

    logins, others, trashed = [], [], 0
    for item in bw.get("items", []):
        if item.get("deletedDate"):
            trashed += 1
        elif item.get("type") == 1:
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

    kept, removed, flagged = [], 0, 0
    for g in sorted(groups.values(),
                    key=lambda g: min(i.get("name", "?").lower() for i in g)):
        g.sort(key=epoch, reverse=True)
        if len(g) == 1:
            kept.append(g[0])
            continue
        passwords = {(i.get("login") or {}).get("password") or "" for i in g}
        names = ", ".join(f"{i.get('name', '?')} ({i.get('revisionDate', '?')[:10]})"
                          for i in g)
        if len(passwords) == 1:
            kept.append(g[0])
            removed += len(g) - 1
            print(f"dedup  {names}  -> keeping newest")
        else:
            for n, item in enumerate(g):
                item = copy.deepcopy(item)
                if n > 0:
                    item["name"] = f"{FLAG} {item.get('name', '?')}"
                    flagged += 1
                kept.append(item)
            print(f"REVIEW {names}  -> different passwords, all kept & flagged")

    login_count = len(kept)

    # Non-logins: drop exact-content duplicates, keep newest
    seen = {}
    for item in others:
        seen.setdefault(normalized(item), []).append(item)
    for g in seen.values():
        g.sort(key=epoch, reverse=True)
        kept.append(g[0])
        if len(g) > 1:
            removed += len(g) - 1
            print(f"dedup  {g[0].get('name', '?')} (x{len(g)}, non-login)"
                  f"  -> keeping newest")

    print(f"\n{login_count} logins and {len(kept) - login_count} other items kept; "
          f"{removed} duplicates and {trashed} trashed items removed; "
          f"{flagged} flagged '{FLAG}'")

    if args.dry_run:
        print("Dry run - nothing written")
        return
    out = {"encrypted": False,
           "folders": bw.get("folders", []),
           "items": kept}
    with open(args.output, "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()

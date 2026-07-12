#!/usr/bin/env python3
"""Diff a Bitwarden export against a Proton Pass export.

Writes a Bitwarden-format JSON containing only the items that are missing
from Proton Pass (or newer in Bitwarden on password conflicts), ready to
import into Proton Pass (Settings -> Import -> Bitwarden).

Matching key for logins: (place, username), where "place" is the URL's
host:port (www. stripped) or an Android app package name, and the
username matches against both Proton Pass itemUsername and itemEmail.

Rules:
- missing from Proton Pass                     -> kept
- identical password already in Proton Pass    -> skipped
- different password, Bitwarden newer          -> kept, name prefixed [CONFLICT]
- different password, Proton Pass newer        -> skipped, listed in the report
- only matches Proton Pass trash               -> skipped (deleted on purpose),
                                                  listed in the report
- notes/cards already in Proton Pass           -> skipped (same name and
                                                  note text / card number)
- other non-login items (identities, ...)      -> kept for manual review

Passwords are compared in-process and never printed.

Usage:
    python bw_protonpass_diff.py bitwarden.json "Proton Pass_export_....zip" -o import_me.json
    python bw_protonpass_diff.py bitwarden.json data.json -o import_me.json

Exports:
- Bitwarden: Tools -> Export vault -> .json (unencrypted)
- Proton Pass: Settings -> Export -> JSON (zip accepted directly)
"""

import argparse
import json
import sys

from common import (bw_epoch, bw_keys, bw_nonlogin_sig, load_bw_export,
                    load_pass_export, pass_keys, pass_nonlogin_sig)


def index_pass(data):
    """Return ({(place, username): [(password, mtime, trashed), ...]},
    sigs, count).

    Every copy sharing a key is kept, so an item counts as identical if
    ANY active copy on the other side has the same password. sigs holds
    the note/card signatures of active non-login items.
    """
    logins, sigs, n = {}, set(), 0
    for vault in data.get("vaults", {}).values():
        for item in vault.get("items", []):
            trashed = item.get("state") != 1
            if item.get("data", {}).get("type") != "login":
                sig = pass_nonlogin_sig(item)
                if sig and not trashed:
                    sigs.add(sig)
                continue
            n += 1
            password = (item["data"].get("content") or {}).get("password", "")
            mtime = item.get("modifyTime", 0)
            for key in pass_keys(item):
                logins.setdefault(key, []).append((password, mtime, trashed))
    return logins, sigs, n


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bitwarden_json", help="unencrypted Bitwarden .json export")
    ap.add_argument("protonpass", help="Proton Pass export zip, or its data.json")
    ap.add_argument("-o", "--output", default="bw_missing.json")
    args = ap.parse_args()

    pass_logins, pass_sigs, pass_count = index_pass(
        load_pass_export(args.protonpass))
    if pass_count == 0:
        sys.exit("Found 0 logins in the Proton Pass export - wrong file?")

    bw = load_bw_export(args.bitwarden_json)

    keep, identical, pass_newer, trash_only = [], 0, [], []
    nonlogin_skipped = 0
    for item in bw.get("items", []):
        if item.get("deletedDate"):
            continue
        if item.get("type") != 1:
            if bw_nonlogin_sig(item) in pass_sigs:
                nonlogin_skipped += 1  # same note/card already in Proton Pass
            else:
                keep.append(item)  # for manual review
            continue

        # Prefer a match against an active Proton Pass item over a trashed
        # one; among active matches, one with an identical password decides
        # it, otherwise compare against the newest.
        matches = [m for k in bw_keys(item) for m in pass_logins.get(k, [])]
        active = [m for m in matches if not m[2]]
        bw_password = (item.get("login") or {}).get("password") or ""
        match = (next((m for m in active if m[0] == bw_password), None)
                 or (max(active, key=lambda m: m[1]) if active else None)
                 or (max(matches, key=lambda m: m[1]) if matches else None))
        if match is None:
            keep.append(item)
            continue

        password, mtime, trashed = match
        name = item.get("name", "?")
        if trashed:
            trash_only.append(name)  # deleted in Proton Pass on purpose
        elif password == bw_password:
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
    print(f"Skipped {identical} identical logins already in Proton Pass")
    if nonlogin_skipped:
        print(f"Skipped {nonlogin_skipped} notes/cards already in Proton Pass")
    if pass_newer:
        print(f"Skipped {len(pass_newer)} conflicts where Proton Pass is newer:")
        for name in pass_newer:
            print(f"  - {name}")
    if trash_only:
        print(f"Skipped {len(trash_only)} that only match the Proton Pass trash "
              f"(deleted on purpose?):")
        for name in trash_only:
            print(f"  - {name}")


if __name__ == "__main__":
    main()

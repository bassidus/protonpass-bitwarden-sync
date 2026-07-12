#!/usr/bin/env python3
"""Diff a Proton Pass export against a Bitwarden export (reverse of
bw_protonpass_diff.py).

Writes a Bitwarden-format JSON containing only the Proton Pass items that
are missing from Bitwarden (or newer in Proton Pass on password conflicts),
ready to import into Bitwarden (Tools -> Import data -> Bitwarden .json).

Matching key for logins: (place, username), where "place" is the URL's
host:port (www. stripped) or an Android app package name, and both
Proton Pass itemUsername and itemEmail are matched against the Bitwarden
username.

Rules:
- missing from Bitwarden                  -> kept
- identical password already in Bitwarden -> skipped
- different password, Proton Pass newer   -> kept, name prefixed [CONFLICT]
- different password, Bitwarden newer     -> skipped, listed in the report
- items in the Proton Pass trash          -> dropped
- notes/cards already in Bitwarden        -> skipped (same name and note
                                             text / card number)
- other non-login items                   -> converted (credit cards become
                                             Bitwarden cards; anything else
                                             becomes a secure note) and kept
                                             for manual review

Passwords are compared in-process and never printed.

Usage:
    python protonpass_bw_diff.py "Proton Pass_export_....zip" bitwarden.json -o import_me.json
    python protonpass_bw_diff.py data.json bitwarden.json -o import_me.json

Exports:
- Proton Pass: Settings -> Export -> JSON (zip accepted directly)
- Bitwarden: Tools -> Export vault -> .json (unencrypted)
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone

from common import (bw_epoch, bw_keys, bw_nonlogin_sig, load_bw_export,
                    load_pass_export, pass_keys)


def index_bw(bw):
    """Return ({(place, username): [(password, epoch), ...]}, sigs, count).

    Every copy sharing a key is kept, so an item counts as identical if
    ANY copy on the other side has the same password. sigs holds the
    note/card signatures of the non-login items.
    """
    logins, sigs, n = {}, set(), 0
    for item in bw.get("items", []):
        if item.get("deletedDate"):
            continue
        if item.get("type") != 1:
            sig = bw_nonlogin_sig(item)
            if sig:
                sigs.add(sig)
            continue
        n += 1
        password = (item.get("login") or {}).get("password") or ""
        epoch = bw_epoch(item)
        for key in bw_keys(item):
            logins.setdefault(key, []).append((password, epoch))
    return logins, sigs, n


def iso(epoch):
    if not epoch:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z")


def bw_fields(idata):
    """Map Proton Pass extraFields to Bitwarden custom fields."""
    fields = []
    for f in idata.get("extraFields") or []:
        d = f.get("data") or {}
        value = d.get("content") or d.get("totpUri") or ""
        hidden = f.get("type") in ("hidden", "totp")
        fields.append({"name": f.get("fieldName") or "field",
                       "value": value,
                       "type": 1 if hidden else 0})
    return fields


def to_bw(item):
    """Convert one active Proton Pass item to a Bitwarden item."""
    idata = item.get("data", {})
    content = idata.get("content") or {}
    meta = idata.get("metadata") or {}
    name = meta.get("name", "?")
    notes = meta.get("note") or ""
    base = {"type": 2, "name": name, "notes": notes or None,
            "favorite": bool(item.get("pinned")),
            "revisionDate": iso(item.get("modifyTime", 0))}
    fields = bw_fields(idata)
    if fields:
        base["fields"] = fields
    ptype = idata.get("type")

    if ptype == "login":
        user = content.get("itemUsername") or content.get("itemEmail") or None
        email = content.get("itemEmail")
        if email and user != email:
            base["notes"] = "\n".join(x for x in (notes, f"Email: {email}") if x)
        uris = [{"match": None, "uri": u}
                for u in content.get("urls") or []]
        apps = ((idata.get("platformSpecific") or {}).get("android") or {}).get(
            "allowedApps") or []
        uris += [{"match": None, "uri": "androidapp://" + a["packageName"]}
                 for a in apps if a.get("packageName")]
        base.update(type=1, login={
            "username": user,
            "password": content.get("password") or None,
            "totp": content.get("totpUri") or None,
            "uris": uris,
        })
    elif ptype == "creditCard":
        month = year = None
        for d in re.findall(r"\d+", content.get("expirationDate") or ""):
            if len(d) == 4:
                year = d
            elif month is None and 1 <= int(d) <= 12:
                month = str(int(d))
            elif year is None and len(d) == 2:
                year = "20" + d  # two-digit year
        extra = [notes] if notes else []
        if content.get("pin"):
            extra.append("PIN: " + content["pin"])
        base.update(type=3, notes="\n".join(extra) or None, card={
            "cardholderName": content.get("cardholderName") or None,
            "brand": None,
            "number": content.get("number") or None,
            "expMonth": month,
            "expYear": year,
            "code": content.get("verificationNumber") or None,
        })
    else:
        # note, alias, identity, ...: best effort as a secure note
        if ptype != "note":
            head = f"[Proton Pass {ptype} - review manually]"
            extra = json.dumps({k: v for k, v in content.items() if v},
                               ensure_ascii=False, indent=2) if content else ""
            base["notes"] = "\n".join(x for x in (head, extra, notes) if x)
        base["secureNote"] = {"type": 0}
    return base


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("protonpass", help="Proton Pass export zip, or its data.json")
    ap.add_argument("bitwarden_json", help="unencrypted Bitwarden .json export")
    ap.add_argument("-o", "--output", default="pass_missing.json")
    args = ap.parse_args()

    bw_logins, bw_sigs, bw_count = index_bw(load_bw_export(args.bitwarden_json))
    if bw_count == 0:
        sys.exit("Found 0 logins in the Bitwarden export - wrong file?")
    data = load_pass_export(args.protonpass)

    keep, identical, bw_newer = [], 0, []
    nonlogin_skipped = 0
    for vault in data.get("vaults", {}).values():
        for item in vault.get("items", []):
            if item.get("state") != 1:
                continue  # Proton Pass trash: deleted on purpose stays deleted
            idata = item.get("data", {})
            name = (idata.get("metadata") or {}).get("name", "?")
            if idata.get("type") != "login":
                converted = to_bw(item)
                if bw_nonlogin_sig(converted) in bw_sigs:
                    nonlogin_skipped += 1  # already in Bitwarden
                else:
                    keep.append(converted)  # for manual review
                continue

            # Among several Bitwarden matches, one with an identical
            # password decides it, otherwise compare against the newest.
            matches = [m for k in pass_keys(item)
                       for m in bw_logins.get(k, [])]
            password = (idata.get("content") or {}).get("password", "")
            match = (next((m for m in matches if m[0] == password), None)
                     or (max(matches, key=lambda m: m[1]) if matches else None))
            if match is None:
                keep.append(to_bw(item))
                continue

            bw_password, epoch = match
            if bw_password == password:
                identical += 1
            elif item.get("modifyTime", 0) > epoch:
                bw_item = to_bw(item)
                bw_item["name"] = f"[CONFLICT, Proton Pass newer] {name}"
                keep.append(bw_item)
            else:
                bw_newer.append(name)

    out = {"encrypted": False, "folders": [], "items": keep}
    with open(args.output, "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

    print(f"Kept {len(keep)} items -> {args.output}")
    print(f"Skipped {identical} identical logins already in Bitwarden")
    if nonlogin_skipped:
        print(f"Skipped {nonlogin_skipped} notes/cards already in Bitwarden")
    if bw_newer:
        print(f"Skipped {len(bw_newer)} conflicts where Bitwarden is newer:")
        for name in bw_newer:
            print(f"  - {name}")


if __name__ == "__main__":
    main()

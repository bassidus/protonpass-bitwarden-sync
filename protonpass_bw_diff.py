#!/usr/bin/env python3
"""Diff a Proton Pass export against a Bitwarden export (reverse of
bw_protonpass_diff.py).

Writes a Bitwarden-format JSON containing only the Pass items that are
missing from Bitwarden (or newer in Pass on password conflicts), ready
to import into Bitwarden (Tools -> Import data -> Bitwarden .json).

Matching key for logins: (place, username), where "place" is the URL's
host:port (www. stripped) or an Android app package name, and both Pass
itemUsername and itemEmail are matched against the Bitwarden username.

Rules:
- missing from Bitwarden                  -> kept
- identical password already in Bitwarden -> skipped
- different password, Pass newer          -> kept, name prefixed [CONFLICT]
- different password, Bitwarden newer     -> skipped, listed in the report
- items in the Pass trash                 -> dropped
- non-login items                         -> converted (notes, credit cards;
                                             anything else becomes a secure
                                             note) and kept for manual review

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
import zipfile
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


def load_pass(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            inner = next(n for n in z.namelist() if n.endswith("data.json"))
            with z.open(inner) as f:
                return json.load(f)
    with open(path) as f:
        return json.load(f)


def load_bw_logins(path):
    """Return ({(place, username): (password, epoch)}, login_count)."""
    with open(path) as f:
        bw = json.load(f)
    if bw.get("encrypted"):
        sys.exit("Bitwarden export is encrypted - re-export as plain .json")

    logins = {}
    n = 0
    for item in bw.get("items", []):
        if item.get("type") != 1 or item.get("deletedDate"):
            continue
        n += 1
        login = item.get("login") or {}
        user = (login.get("username") or "").lower()
        password = login.get("password") or ""
        ts = item.get("revisionDate")
        epoch = (datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
                 if ts else 0)
        places = {place(u.get("uri")) for u in login.get("uris") or []} - {None}
        if not places:
            places = {"name:" + (item.get("name") or "?").strip().lower()}
        for key in ((p, user) for p in places):
            prev = logins.get(key)
            if prev and epoch < prev[1]:
                continue  # keep the newest
            logins[key] = (password, epoch)
    return logins, n


def pass_keys(idata, name):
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
        places = {"name:" + name.strip().lower()}
    return {(p, u) for p in places for u in users}


def iso(epoch):
    if not epoch:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z")


def bw_fields(idata):
    """Map Pass extraFields to Bitwarden custom fields."""
    fields = []
    for f in idata.get("extraFields") or []:
        value = (f.get("data") or {}).get("content", "")
        hidden = f.get("type") == "hidden"
        fields.append({"name": f.get("fieldName") or "field",
                       "value": value,
                       "type": 1 if hidden else 0})
    return fields


def to_bw(item):
    """Convert one active Proton Pass item to a Bitwarden item."""
    idata = item.get("data", {})
    content = idata.get("content", {}) or {}
    meta = idata.get("metadata", {})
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
                for u in content.get("urls", []) or []]
        apps = (idata.get("platformSpecific", {}) or {}).get(
            "android", {}).get("allowedApps", []) or []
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
        digits = re.findall(r"\d+", content.get("expirationDate") or "")
        for d in digits:
            if len(d) == 4:
                year = d
            elif 1 <= int(d) <= 12:
                month = str(int(d))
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

    bw_logins, bw_count = load_bw_logins(args.bitwarden_json)
    if bw_count == 0:
        sys.exit("Found 0 logins in the Bitwarden export - wrong file?")
    data = load_pass(args.protonpass)

    keep, identical, bw_newer = [], 0, []
    for vault in data.get("vaults", {}).values():
        for item in vault.get("items", []):
            if item.get("state") != 1:
                continue  # Pass trash: deleted on purpose stays deleted
            idata = item.get("data", {})
            name = idata.get("metadata", {}).get("name", "?")
            if idata.get("type") != "login":
                keep.append(to_bw(item))  # for manual review
                continue

            keys = pass_keys(idata, name)
            match = next((bw_logins[k] for k in keys if k in bw_logins), None)
            if match is None:
                keep.append(to_bw(item))
                continue

            password, epoch = match
            if password == idata.get("content", {}).get("password", ""):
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
    if bw_newer:
        print(f"Skipped {len(bw_newer)} conflicts where Bitwarden is newer:")
        for name in bw_newer:
            print(f"  - {name}")


if __name__ == "__main__":
    main()

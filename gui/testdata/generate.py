#!/usr/bin/env python3
"""Write made-up vault exports for the tests: generate.py OUTDIR SEED

Seed 0 is a small readable vault covering every rule. Other seeds give random
vaults with plenty of collisions. Nothing in here is a real account.
"""

import json
import random
import sys
import zipfile
from pathlib import Path


def iso(day, tail=".000Z"):
    return f"2024-{1 + day // 28:02d}-{1 + day % 28:02d}T12:00:00{tail}"


def epoch(day):
    from datetime import datetime
    return int(datetime.fromisoformat(iso(day, "+00:00")).timestamp())


def bw_login(name, user, password, day, uris=(), **extra):
    item = {"id": f"id-{random.random()}", "folderId": None, "type": 1,
            "name": name, "notes": None, "favorite": False,
            "login": {"uris": [{"match": None, "uri": u} for u in uris],
                      "username": user, "password": password, "totp": None},
            "revisionDate": iso(day), "deletedDate": None}
    item.update(extra)
    return item


def bw_other(kind, name, day, **extra):
    return {"id": f"id-{random.random()}", "type": kind, "name": name,
            "notes": None, "revisionDate": iso(day), "deletedDate": None, **extra}


def pp(kind, name, day, content=None, note="", state=1, apps=(), fields=(), **extra):
    return {"itemId": f"id-{random.random()}", "state": state, "pinned": False,
            "createTime": epoch(day), "modifyTime": epoch(day),
            "data": {"metadata": {"name": name, "note": note,
                                  "itemUuid": f"{random.random()}"},
                     "extraFields": list(fields),
                     "platformSpecific": {"android": {"allowedApps": [
                         {"packageName": a, "hashes": [], "appName": a} for a in apps]}},
                     "type": kind, "content": content or {}}, **extra}


def pp_login(name, user, password, day, urls=(), email="", totp="", **extra):
    return pp("login", name, day, {"itemEmail": email, "itemUsername": user,
                                   "password": password, "urls": list(urls),
                                   "totpUri": totp, "passkeys": []}, **extra)


def fixed():
    bw = [
        bw_login("GitHub", "Robin", "same", 10, ["https://www.github.com/login"]),
        bw_login("GitHub old", "robin", "same", 5, ["github.com"], notes="recovery: <b>a&b</b>"),
        bw_login("Router", "admin", "r1", 9, ["http://192.168.1.1:8080"]),
        bw_login("NAS", "admin", "n1", 9, ["http://192.168.1.1:9090/ui"]),
        bw_login("Räksmörgås 🦐", "å@example.com", "pä\"ss\\w\nord\u2028", 20, ["https://räk.example"]),
        bw_login("Räksmörgås gammal", "å@example.com", "older", 2, ["https://räk.example/x"]),
        bw_login("Bridge A", "kim", "x", 3, ["https://a.example"]),
        bw_login("Bridge B", "kim", "x", 4, ["https://b.example"]),
        bw_login("Bridge AB", "kim", "x", 1, ["https://a.example", "https://b.example"]),
        bw_login("Bank app", "kim", "b", 30, ["androidapp://com.example.bank"]),
        bw_login("No address", "kim@example.com", "n", 3),
        bw_login("no address ", "kim@example.com", "n", 6),
        bw_login("Other no address", "kim@example.com", "z", 3),
        bw_login("Deleted", "kim", "d", 3, ["https://deleted.example"], deletedDate=iso(50)),
        bw_login("Trashed in Pass", "kim", "t", 3, ["https://trash.example"]),
        bw_login("Bitwarden newer", "kim", "new", 40, ["https://bwnew.example"]),
        bw_login("Pass newer", "kim", "old", 1, ["https://ppnew.example"]),
        bw_login("Bad port", "kim", "p", 1, ["https://host.example:99999"]),
        bw_login("Null user", None, None, 1, ["https://null.example"]),
        bw_other(2, "Wifi", 1, notes="hunter2", secureNote={"type": 0}),
        bw_other(2, "Wifi", 7, notes="hunter2", secureNote={"type": 0}),
        bw_other(2, "Only in Bitwarden", 7, notes="x", secureNote={"type": 0}),
        bw_other(3, "Visa", 7, card={"number": "4111111111111111", "code": "1"}),
        bw_other(4, "Me", 7, identity={"firstName": "Robin"}),
    ]
    one = [
        pp_login("GitHub", "robin", "same", 8, ["https://github.com/"], email="robin@example.com"),
        pp_login("GitHub", "", "same", 12, ["https://github.com/"], email="robin@example.com",
                 totp="otpauth://totp/x?secret=ABC&issuer=x"),
        pp_login("Trashed", "kim", "t", 3, ["https://trash.example"], state=2),
        pp_login("Bitwarden newer", "kim", "old", 1, ["https://bwnew.example"]),
        pp_login("Pass newer", "kim", "new", 40, ["https://ppnew.example"]),
        pp_login("Pass newer", "kim", "newest", 41, ["https://ppnew.example"], note="note"),
        pp_login("Only in Pass", "kim", "o", 41, ["https://only.example"], email="kim@example.com",
                 apps=["com.example.Only"], note="line", pinned=True, fields=[
                     {"fieldName": "PIN", "type": "hidden", "data": {"content": "1234"}},
                     {"fieldName": "", "type": "text", "data": {"content": "plain"}},
                     {"fieldName": "2FA", "type": "totp", "data": {"totpUri": "otpauth://x"}}]),
        pp_login("Bank", "kim", "b", 3, apps=["com.example.bank"]),
        pp("note", "Wifi", 3, note="hunter2"),
        pp("note", "Pass note", 3, note="åäö"),
        pp("note", "Pass note", 4, note="åäö"),
    ]
    two = [
        pp("creditCard", "Visa", 3, {"number": "4111111111111111", "cardholderName": "R"}),
        pp("creditCard", "Mastercard", 3, {"number": "5555", "pin": "0000", "expirationDate": "2027-01",
                                           "verificationNumber": "9"}, note="blue"),
        pp("creditCard", "Amex", 3, {"number": "37", "expirationDate": "0928"}),
        pp("creditCard", "Short", 3, {"number": "38", "expirationDate": "09/28"}),
        pp("alias", "Alias", 3, note="fwd"),
        pp("identity", "Identity", 3, {"fullName": "Robin \"R\" Ö", "empty": "", "none": None,
                                       "extra": [], "sections": [{"a": 1, "b": []}], "n": 1.50}),
    ]
    return bw, {"zz-first": one, "aa-second": two}


def fuzz(r):
    hosts = ["a.example", "www.a.example", "b.example:8443", "b.example", "c.example:0", "[::1]:80", "u:p@d.example"]
    schemes = ["https://", "http://", "", "ftp://", " https://"]
    junk = ["", "not a url://x", "https://", "https://x:abc", "/x?u=http://a.example", "https://[::1", "androidapp://com.app"]
    users = ["kim", "Kim", "robin@example.com", "", None]
    names = ["Alpha", "alpha ", "Beta", "Åre", "ångström", "z"]

    def urls():
        return [r.choice(junk) if r.random() < .2 else
                r.choice(schemes) + r.choice(hosts) + r.choice(["", "/p", "?q", "#f"])
                for _ in range(r.randrange(3))]

    bw, vaults = [], {}
    for _ in range(60):
        if r.random() < .8:
            i = bw_login(r.choice(names), r.choice(users), r.choice("xy"), r.randrange(300), urls())
        elif r.random() < .5:
            i = bw_other(2, r.choice(names), r.randrange(300), notes=r.choice("mn"))
        else:
            i = bw_other(3, r.choice(names), r.randrange(300), card={"number": r.choice("12")})
        if r.random() < .1:
            i["deletedDate"] = iso(1)
        bw.append(i)
    for v in ("v2", "v1", "v3"):
        vaults[v] = []
        for _ in range(20):
            state = 2 if r.random() < .2 else 1
            day = r.randrange(300)
            if r.random() < .8:
                i = pp_login(r.choice(names), r.choice(users), r.choice("xy"), day, urls(),
                             email=r.choice(users) or "", state=state,
                             apps=["com.app"] if r.random() < .1 else [])
            elif r.random() < .5:
                i = pp("note", r.choice(names), day, note=r.choice("mn"), state=state)
            else:
                i = pp("creditCard", r.choice(names), day, {"number": r.choice("12")}, state=state)
            vaults[v].append(i)
    return bw, vaults


def main():
    out, seed = Path(sys.argv[1]), int(sys.argv[2])
    random.seed(seed)
    bw, vaults = fuzz(random) if seed else fixed()
    (out / "bitwarden.json").write_text(json.dumps(
        {"encrypted": False, "folders": [{"id": "f", "name": "Földer"}], "items": bw},
        ensure_ascii=False, indent=2), encoding="utf-8")
    with zipfile.ZipFile(out / "protonpass.zip", "w") as z:
        z.writestr("Proton Pass/data.json", json.dumps(
            {"version": "1.2.3", "userId": "u", "encrypted": False,
             "vaults": {k: {"name": k, "items": v} for k, v in vaults.items()}},
            ensure_ascii=False))


if __name__ == "__main__":
    main()

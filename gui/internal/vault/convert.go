package vault

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// orNil turns an empty string into JSON null.
func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func joinLines(parts ...string) string {
	var kept []string
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "\n")
}

func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case string:
		return v == ""
	case json.Number:
		f, _ := v.Float64()
		return f == 0
	case []any:
		return len(v) == 0
	case *Object:
		return v == nil || len(v.keys) == 0
	}
	return false
}

// toBitwarden converts an active Proton Pass item (to_bw in
// protonpass_bw_diff.py).
func toBitwarden(item *Object) *Object {
	data, content := item.obj("data"), passContent(item)
	notes := data.obj("metadata").str("note")
	var revised any
	if t := passModified(item); t != 0 {
		revised = time.Unix(int64(t), 0).UTC().Format("2006-01-02T15:04:05.000Z")
	}
	out := newObject(
		"type", 2,
		"name", passName(item),
		"notes", orNil(notes),
		"favorite", !empty(item.get("pinned")),
		"revisionDate", revised,
	)
	if f := customFields(data); len(f) > 0 {
		out.set("fields", f)
	}

	switch kind := data.str("type"); kind {
	case "login":
		email := content.str("itemEmail")
		user := content.str("itemUsername")
		if user == "" {
			user = email
		}
		if email != "" && user != email {
			out.set("notes", joinLines(notes, "Email: "+email))
		}
		uris := []any{}
		for _, u := range passURLs(item) {
			uris = append(uris, newObject("match", nil, "uri", u))
		}
		for _, a := range passApps(item) {
			uris = append(uris, newObject("match", nil, "uri", "androidapp://"+a))
		}
		out.set("type", 1)
		out.set("login", newObject(
			"username", orNil(user),
			"password", orNil(content.str("password")),
			"totp", orNil(content.str("totpUri")),
			"uris", uris,
		))
	case "creditCard":
		month, year := expiry(content.str("expirationDate"))
		pin := content.str("pin")
		if pin != "" {
			pin = "PIN: " + pin
		}
		out.set("type", 3)
		out.set("notes", orNil(joinLines(notes, pin)))
		out.set("card", newObject(
			"cardholderName", orNil(content.str("cardholderName")),
			"brand", nil,
			"number", orNil(content.str("number")),
			"expMonth", orNil(month),
			"expYear", orNil(year),
			"code", orNil(content.str("verificationNumber")),
		))
	default:
		// note, alias, identity, ...: best effort as a secure note
		if kind != "note" {
			extra := ""
			if !empty(content) {
				filled := newObject()
				for _, k := range content.keys {
					if !empty(content.values[k]) {
						filled.set(k, content.values[k])
					}
				}
				extra = encode(filled, true, false)
			}
			out.set("notes", joinLines("[Proton Pass "+kind+" - review manually]", extra, notes))
		}
		out.set("secureNote", newObject("type", 0))
	}
	return out
}

func customFields(data *Object) []any {
	var fields []any
	for _, f := range data.objects("extraFields") {
		d := f.obj("data")
		value := d.get("content")
		if empty(value) {
			value = d.get("totpUri")
		}
		if empty(value) {
			value = ""
		}
		name := f.str("fieldName")
		if name == "" {
			name = "field"
		}
		kind := 0
		if t := f.str("type"); t == "hidden" || t == "totp" {
			kind = 1
		}
		fields = append(fields, newObject("name", name, "value", value, "type", kind))
	}
	return fields
}

var digits = regexp.MustCompile(`[0-9]+`)

func expiry(s string) (month, year string) {
	for _, d := range digits.FindAllString(s, -1) {
		n, _ := strconv.Atoi(d)
		switch {
		case len(d) == 4:
			year = d
		case month == "" && n >= 1 && n <= 12:
			month = strconv.Itoa(n)
		case year == "" && len(d) == 2:
			year = "20" + d
		}
	}
	return month, year
}

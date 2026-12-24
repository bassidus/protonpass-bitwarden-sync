package vault

import (
	"strconv"
	"strings"
	"time"
)

// This file mirrors common.py. Change the rules in both places.

const Flag = "[DUPLICATE? different passwords]"

// key identifies a login: a place (host:port, app package or name) and a user.
type key struct{ place, user string }

// place returns host:port (www. stripped) or an Android package name, else "".
// It follows Python's urlparse, which is more forgiving than net/url.
func place(url string) string {
	if url == "" {
		return ""
	}
	if !strings.Contains(url, "://") {
		url = "https://" + url
	}
	url = strings.TrimLeftFunc(url, func(r rune) bool { return r <= ' ' })
	url = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(url)
	scheme, rest, _ := strings.Cut(url, ":")
	if !validScheme(scheme) || !strings.HasPrefix(rest, "//") {
		return ""
	}
	netloc := rest[2:]
	if i := strings.IndexAny(netloc, "/?#"); i >= 0 {
		netloc = netloc[:i]
	}
	if strings.Contains(netloc, "[") != strings.Contains(netloc, "]") {
		return ""
	}
	netloc = netloc[strings.LastIndex(netloc, "@")+1:]
	var host, port string
	if _, bracketed, ok := strings.Cut(netloc, "["); ok {
		host, port, _ = strings.Cut(bracketed, "]")
		_, port, _ = strings.Cut(port, ":")
	} else {
		host, port, _ = strings.Cut(netloc, ":")
	}
	host = strings.TrimPrefix(strings.ToLower(host), "www.")
	if host == "" {
		return ""
	}
	if port == "" {
		return host
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return ""
	}
	if n == 0 {
		return host
	}
	return host + ":" + strconv.FormatUint(n, 10)
}

func validScheme(s string) bool {
	for i, r := range s {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if !letter && (i == 0 || !(r >= '0' && r <= '9' || strings.ContainsRune("+-.", r))) {
			return false
		}
	}
	return s != ""
}

func nameKey(name string) string {
	return "name:" + strings.ToLower(strings.TrimSpace(name))
}

// keySet builds every (place, user) pair, skipping blanks and repeats.
func keySet(places []string, name string, users []string) []key {
	var keys []key
	seen := map[key]bool{}
	add := func(p string) {
		for _, u := range users {
			if k := (key{p, u}); !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	for _, p := range places {
		if p != "" {
			add(p)
		}
	}
	if len(keys) == 0 {
		// No URL or app: only group with same-named items.
		add(nameKey(name))
	}
	return keys
}

// Bitwarden items

func bwTrashed(i *Object) bool {
	return i.str("deletedDate") != ""
}

func bwType(i *Object) int        { return int(i.num("type")) }
func bwIsLogin(i *Object) bool    { return bwType(i) == 1 }
func bwPassword(i *Object) string { return i.obj("login").str("password") }

func bwName(i *Object) string {
	if n := i.str("name"); n != "" {
		return n
	}
	return "?"
}

func bwKeys(i *Object) []key {
	login := i.obj("login")
	var places []string
	for _, u := range login.objects("uris") {
		places = append(places, place(u.str("uri")))
	}
	return keySet(places, bwName(i), []string{strings.ToLower(login.str("username"))})
}

// bwEpoch returns revisionDate as a unix epoch, 0 when missing. An unreadable
// date is an error: guessing could keep the wrong password.
func bwEpoch(i *Object) float64 {
	ts := i.str("revisionDate")
	if ts == "" {
		return 0
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, ts, time.Local); err == nil {
			return float64(t.UnixMicro()) / 1e6
		}
	}
	panic(UserError("The Bitwarden export has an item with a date that can't be read: “" + bwName(i) + "”."))
}

func bwDay(i *Object) string {
	if d := i.str("revisionDate"); len(d) >= 10 {
		return d[:10]
	}
	return ""
}

// sig identifies a note or card, to recognize one already on the other side.
type sig struct{ kind, name, content string }

func bwSig(i *Object) (sig, bool) {
	switch bwType(i) {
	case 2:
		return sig{"note", i.str("name"), i.str("notes")}, true
	case 3:
		return sig{"card", i.str("name"), i.obj("card").str("number")}, true
	}
	return sig{}, false
}

// Proton Pass items

func passTrashed(i *Object) bool     { return i.num("state") != 1 }
func passType(i *Object) string      { return i.obj("data").str("type") }
func passIsLogin(i *Object) bool     { return passType(i) == "login" }
func passContent(i *Object) *Object  { return i.obj("data").obj("content") }
func passPassword(i *Object) string  { return passContent(i).str("password") }
func passModified(i *Object) float64 { return i.num("modifyTime") }

func passName(i *Object) string {
	if n := i.obj("data").obj("metadata").str("name"); n != "" {
		return n
	}
	return "?"
}

func passApps(i *Object) []string {
	var apps []string
	for _, a := range i.obj("data").obj("platformSpecific").obj("android").objects("allowedApps") {
		if p := a.str("packageName"); p != "" {
			apps = append(apps, p)
		}
	}
	return apps
}

func passURLs(i *Object) []string {
	var urls []string
	for _, u := range passContent(i).arr("urls") {
		if s, ok := u.(string); ok {
			urls = append(urls, s)
		}
	}
	return urls
}

func passKeys(i *Object) []key {
	content := passContent(i)
	var users []string
	for _, k := range []string{"itemUsername", "itemEmail"} {
		if u := content.str(k); u != "" {
			users = append(users, strings.ToLower(u))
		}
	}
	if len(users) == 0 {
		users = []string{""}
	}
	var places []string
	for _, u := range passURLs(i) {
		places = append(places, place(u))
	}
	for _, a := range passApps(i) {
		places = append(places, strings.ToLower(a))
	}
	return keySet(places, passName(i), users)
}

func passDay(i *Object) string {
	t := passModified(i)
	if t == 0 {
		return ""
	}
	return time.Unix(int64(t), 0).UTC().Format("2006-01-02")
}

func passSig(i *Object) (sig, bool) {
	meta := i.obj("data").obj("metadata")
	switch passType(i) {
	case "note":
		return sig{"note", meta.str("name"), meta.str("note")}, true
	case "creditCard":
		return sig{"card", meta.str("name"), passContent(i).str("number")}, true
	}
	return sig{}, false
}

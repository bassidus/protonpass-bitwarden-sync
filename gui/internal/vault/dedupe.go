package vault

import (
	"archive/zip"
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// format is what the shared deduplication needs to know about an item.
type format struct {
	name     func(*Object) string
	setName  func(*Object, string)
	day      func(*Object) string
	modified func(*Object) float64
	password func(*Object) string
	keys     func(*Object) []key
	// identity is the content of a non-login, without ids and dates.
	identity func(*Object) string
	// extras lists the parts of a login that vanish with a removed copy.
	extras func(*Object) []any
}

func (f format) newestFirst(g []*Object) {
	slices.SortStableFunc(g, func(a, b *Object) int {
		x, y := f.modified(a), f.modified(b)
		switch {
		case x > y:
			return -1
		case x < y:
			return 1
		}
		return 0
	})
}

// losesExtras reports whether a removed copy has notes, a 2FA code or the like
// that the kept copy doesn't.
func (f format) losesExtras(kept *Object, removed []*Object) bool {
	have := f.extras(kept)
	for _, r := range removed {
		for n, x := range f.extras(r) {
			if !empty(x) && encode(x, false, true) != encode(have[n], false, true) {
				return true
			}
		}
	}
	return false
}

// group joins logins that share any key.
func (f format) group(logins []*Object) [][]*Object {
	parent := make([]int, len(logins))
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	owner := map[key]int{}
	for i, item := range logins {
		parent[i] = i
		for _, k := range f.keys(item) {
			j, ok := owner[k]
			if !ok {
				owner[k] = i
				j = i
			}
			parent[find(i)] = find(j)
		}
	}
	at := map[int]int{}
	var groups [][]*Object
	for i, item := range logins {
		root := find(i)
		n, ok := at[root]
		if !ok {
			n = len(groups)
			at[root] = n
			groups = append(groups, nil)
		}
		groups[n] = append(groups[n], item)
	}
	first := func(g []*Object) string {
		names := make([]string, len(g))
		for i, item := range g {
			names[i] = strings.ToLower(f.name(item))
		}
		return slices.Min(names)
	}
	slices.SortStableFunc(groups, func(a, b []*Object) int {
		return strings.Compare(first(a), first(b))
	})
	return groups
}

func (f format) entry(g []*Object) Entry {
	var days, names []string
	for _, i := range g {
		day := f.day(i)
		if day == "" {
			day = "unknown date"
		}
		days = append(days, day)
		if n := f.name(i); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return Entry{Name: strings.Join(names, ", "),
		Detail: fmt.Sprintf("%d copies: %s", len(g), strings.Join(days, ", "))}
}

func (f format) dedupe(logins, others []*Object, trashed int) (*Result, []any) {
	var kept []any
	var removed, review []Entry
	c := Counts{Trashed: trashed}
	for _, g := range f.group(logins) {
		f.newestFirst(g)
		kept = append(kept, g[0])
		if len(g) == 1 {
			continue
		}
		same := !slices.ContainsFunc(g, func(i *Object) bool { return f.password(i) != f.password(g[0]) })
		e := f.entry(g)
		if same {
			c.Removed += len(g) - 1
			if f.losesExtras(g[0], g[1:]) {
				e.Warn = true
				e.Detail += ". An older copy has different notes, 2FA code, web addresses or other details. Copy over what you need before you delete anything."
			}
			removed = append(removed, e)
			continue
		}
		for _, item := range g[1:] {
			item = item.clone()
			f.setName(item, Flag+" "+f.name(item))
			c.Flagged++
			kept = append(kept, item)
		}
		review = append(review, e)
	}
	c.KeptLogins = len(kept)

	at := map[string]int{}
	var same [][]*Object
	for _, item := range others {
		id := f.identity(item)
		n, ok := at[id]
		if !ok {
			n = len(same)
			at[id] = n
			same = append(same, nil)
		}
		same[n] = append(same[n], item)
	}
	for _, g := range same {
		f.newestFirst(g)
		kept = append(kept, g[0])
		if len(g) > 1 {
			c.Removed += len(g) - 1
			removed = append(removed, f.entry(g))
		}
	}
	c.Kept = len(kept)

	slices.SortStableFunc(removed, func(a, b Entry) int {
		if a.Warn == b.Warn {
			return 0
		}
		if a.Warn {
			return -1
		}
		return 1
	})
	r := &Result{Counts: c, Changed: c.Removed+c.Flagged > 0}
	r.section("warn", "Same login, different passwords",
		"All copies are kept. The older ones get “"+Flag+"” in the name. After importing, find out which password works and delete the rest.", review)
	r.section("plain", "Items with extra copies",
		"These copies have the same password. Only the newest copy is kept, exactly as it is. Nothing is merged from the older ones.", removed)
	return r, kept
}

func dedupeBitwarden(e *Export) (*Result, error) {
	f := format{
		name:     bwName,
		setName:  func(i *Object, n string) { i.set("name", n) },
		day:      bwDay,
		modified: bwEpoch,
		password: bwPassword,
		keys:     bwKeys,
		identity: func(i *Object) string {
			i = i.clone()
			for _, k := range []string{"id", "folderId", "organizationId", "collectionIds", "revisionDate", "creationDate", "deletedDate"} {
				i.remove(k)
			}
			return encode(i, false, true)
		},
		extras: func(i *Object) []any {
			l := i.obj("login")
			return []any{i.get("notes"), i.get("fields"), l.get("totp"), l.get("uris"), l.get("fido2Credentials")}
		},
	}
	var logins, others []*Object
	trashed := 0
	for _, i := range e.root.objects("items") {
		switch {
		case bwTrashed(i):
			trashed++
		case bwIsLogin(i):
			logins = append(logins, i)
		default:
			others = append(others, i)
		}
	}
	r, kept := f.dedupe(logins, others, trashed)
	r.Filename = "bitwarden-clean.json"
	r.MIME = "application/json"
	r.Data = bitwardenFile(e.root.get("folders"), kept)
	return r, nil
}

func dedupePass(e *Export) (*Result, error) {
	f := format{
		name:     passName,
		setName:  func(i *Object, n string) { i.obj("data").obj("metadata").set("name", n) },
		day:      passDay,
		modified: passModified,
		password: passPassword,
		keys:     passKeys,
		identity: func(i *Object) string {
			d := i.obj("data")
			if d == nil {
				return ""
			}
			d = d.clone()
			d.obj("metadata").remove("itemUuid") // unique per copy
			return encode(d, false, true)
		},
		extras: func(i *Object) []any {
			d, c := i.obj("data"), passContent(i)
			return []any{d.obj("metadata").get("note"), d.get("extraFields"), c.get("totpUri"),
				c.get("urls"), c.get("itemEmail"), c.get("itemUsername"), c.get("passkeys")}
		},
	}
	var logins, others []*Object
	trashed := 0
	for _, i := range e.passItems() {
		switch {
		case passTrashed(i):
			trashed++
		case passIsLogin(i):
			logins = append(logins, i)
		default:
			others = append(others, i)
		}
	}
	r, kept := f.dedupe(logins, others, trashed)
	if kept == nil {
		kept = []any{}
	}

	id := "vault"
	if keys := e.root.obj("vaults").keys; len(keys) > 0 {
		id = keys[0]
	}
	out := newObject(
		"version", e.root.get("version"),
		"userId", e.root.get("userId"),
		"encrypted", false,
		"vaults", newObject(id, newObject(
			"name", "Personal",
			"description", "",
			"display", newObject("color", 0, "icon", 0),
			"items", kept,
		)),
	)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, err := z.Create("Proton Pass/data.json")
	if err != nil {
		return nil, err
	}
	if _, err := w.Write([]byte(encode(out, false, false))); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	r.Filename = "protonpass-clean.zip"
	r.MIME = "application/zip"
	r.Data = buf.Bytes()
	return r, nil
}

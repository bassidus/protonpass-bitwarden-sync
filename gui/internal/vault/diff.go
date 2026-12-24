package vault

// copyOf is one login on the receiving side.
type copyOf struct {
	password string
	modified float64
	trashed  bool
}

// bestMatch picks the copy that decides what happens to a login: an active one
// with the same password, else the newest active one, else the newest in the
// trash.
func bestMatch(index map[key][]copyOf, keys []key, password string) *copyOf {
	var active, trashed *copyOf
	for _, k := range keys {
		for _, m := range index[k] {
			switch {
			case m.trashed:
				if trashed == nil || m.modified > trashed.modified {
					trashed = &m
				}
			case m.password == password:
				return &m
			case active == nil || m.modified > active.modified:
				active = &m
			}
		}
	}
	if active != nil {
		return active
	}
	return trashed
}

func emptyTarget(k Kind) error {
	return UserError("There are no logins in the " + k.String() + " export, so it may be the wrong file. If that vault really is empty, you don't need this app: import the full export directly.")
}

// diffLists collects the outcome of a diff for the review.
type diffLists struct {
	counts                                       Counts
	added, conflicts, manual, newer, inTrashOnly []Entry
}

func (d *diffLists) result(from, to Kind, filename string, data []byte) *Result {
	r := &Result{Counts: d.counts, Changed: d.counts.Kept > 0, Filename: filename, MIME: "application/json", Data: data}
	f, t := from.String(), to.String()
	r.section("warn", "Different passwords, "+f+" is newer",
		"These will be imported next to the existing entry, with “[CONFLICT, "+f+" newer]” in the name. After importing, keep the one that works and delete the other.", d.conflicts)
	r.section("warn", "Different passwords, "+t+" is newer",
		"These are not in the file. "+t+" already has the more recent password. Check them if you're unsure.", d.newer)
	r.section("warn", "Only found in the "+t+" trash",
		"These are not in the file, because you seem to have deleted them on purpose. Restore them from the trash if you want them back.", d.inTrashOnly)
	r.section("warn", "Other items to look over",
		"Notes, cards, identities and similar items that weren't recognized in "+t+". They will be imported, so check for duplicates afterwards.", d.manual)
	r.section("good", "New logins", "These are missing in "+t+" and will be imported.", d.added)
	return r
}

func bitwardenToPass(bw, pass *Export) (*Result, error) {
	index := map[key][]copyOf{}
	sigs := map[sig]bool{}
	logins := 0
	for _, i := range pass.passItems() {
		if !passIsLogin(i) {
			if s, ok := passSig(i); ok && !passTrashed(i) {
				sigs[s] = true
			}
			continue
		}
		logins++
		for _, k := range passKeys(i) {
			index[k] = append(index[k], copyOf{passPassword(i), passModified(i), passTrashed(i)})
		}
	}
	if logins == 0 {
		return nil, emptyTarget(ProtonPass)
	}

	var d diffLists
	var keep []any
	for _, i := range bw.root.objects("items") {
		if bwTrashed(i) {
			d.counts.Trashed++
			continue
		}
		entry := Entry{Name: bwName(i), Detail: dated(bwDay(i))}
		if !bwIsLogin(i) {
			if s, ok := bwSig(i); ok && sigs[s] {
				d.counts.NonLoginExists++
			} else {
				keep = append(keep, i)
				d.manual = append(d.manual, entry)
			}
			continue
		}
		m := bestMatch(index, bwKeys(i), bwPassword(i))
		switch {
		case m == nil:
			keep = append(keep, i)
			d.added = append(d.added, entry)
		case m.trashed:
			d.inTrashOnly = append(d.inTrashOnly, entry)
		case m.password == bwPassword(i):
			d.counts.Identical++
		case bwEpoch(i) > m.modified:
			i.set("name", "[CONFLICT, Bitwarden newer] "+bwName(i))
			keep = append(keep, i)
			d.conflicts = append(d.conflicts, entry)
		default:
			d.newer = append(d.newer, entry)
		}
	}
	d.counts.Kept = len(keep)
	d.counts.TargetNewer = len(d.newer)
	d.counts.Conflicts = len(d.conflicts)
	d.counts.TrashOnly = len(d.inTrashOnly)
	return d.result(Bitwarden, ProtonPass, "import-into-proton-pass.json",
		bitwardenFile(bw.root.get("folders"), keep)), nil
}

func passToBitwarden(pass, bw *Export) (*Result, error) {
	index := map[key][]copyOf{}
	sigs := map[sig]bool{}
	logins := 0
	for _, i := range bw.root.objects("items") {
		if bwTrashed(i) {
			continue
		}
		if !bwIsLogin(i) {
			if s, ok := bwSig(i); ok {
				sigs[s] = true
			}
			continue
		}
		logins++
		for _, k := range bwKeys(i) {
			index[k] = append(index[k], copyOf{bwPassword(i), bwEpoch(i), false})
		}
	}
	if logins == 0 {
		return nil, emptyTarget(Bitwarden)
	}

	var d diffLists
	var keep []any
	for _, i := range pass.passItems() {
		if passTrashed(i) {
			d.counts.Trashed++
			continue
		}
		entry := Entry{Name: passName(i), Detail: dated(passDay(i))}
		converted := toBitwarden(i)
		if !passIsLogin(i) {
			if s, ok := bwSig(converted); ok && sigs[s] {
				d.counts.NonLoginExists++
			} else {
				keep = append(keep, converted)
				d.manual = append(d.manual, entry)
			}
			continue
		}
		m := bestMatch(index, passKeys(i), passPassword(i))
		switch {
		case m == nil:
			keep = append(keep, converted)
			d.added = append(d.added, entry)
		case m.password == passPassword(i):
			d.counts.Identical++
		case passModified(i) > m.modified:
			converted.set("name", "[CONFLICT, Proton Pass newer] "+passName(i))
			keep = append(keep, converted)
			d.conflicts = append(d.conflicts, entry)
		default:
			d.newer = append(d.newer, entry)
		}
	}
	d.counts.Kept = len(keep)
	d.counts.TargetNewer = len(d.newer)
	d.counts.Conflicts = len(d.conflicts)
	return d.result(ProtonPass, Bitwarden, "import-into-bitwarden.json",
		bitwardenFile(nil, keep)), nil
}

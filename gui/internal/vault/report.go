package vault

import "strings"

// Counts are the same totals the Python scripts print.
type Counts struct {
	Kept           int `json:"kept"`
	KeptLogins     int `json:"keptLogins"`
	Removed        int `json:"removed"`
	Flagged        int `json:"flagged"`
	Trashed        int `json:"trashed"`
	Identical      int `json:"identical"`
	NonLoginExists int `json:"nonLoginExists"`
	TargetNewer    int `json:"targetNewer"`
	TrashOnly      int `json:"trashOnly"`
	Conflicts      int `json:"conflicts"` // part of Kept; not in the scripts' reports
}

// Entry is one line in the review. It never contains a password.
type Entry struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
	Warn   bool   `json:"warn,omitempty"`
}

type Section struct {
	Title   string  `json:"title"`
	Help    string  `json:"help"`
	Tone    string  `json:"tone"` // "good", "warn" or "plain"
	Entries []Entry `json:"entries"`
}

type Result struct {
	Counts   Counts    `json:"counts"`
	Changed  bool      `json:"changed"` // false: there is nothing to import
	Sections []Section `json:"sections"`
	Filename string    `json:"filename"`
	MIME     string    `json:"mime"`
	Data     []byte    `json:"data"`
}

// section adds a section, unless it would be empty.
func (r *Result) section(tone, title, help string, entries []Entry) {
	if len(entries) > 0 {
		r.Sections = append(r.Sections, Section{title, help, tone, entries})
	}
}

func dated(day string) string {
	if day == "" {
		return "Unknown date"
	}
	return "Last changed " + day
}

type Task string

const (
	BitwardenToPass Task = "bitwarden-to-protonpass"
	PassToBitwarden Task = "protonpass-to-bitwarden"
	DedupeBitwarden Task = "dedupe-bitwarden"
	DedupePass      Task = "dedupe-protonpass"
)

// Needs lists the exports a task takes, nil for an unknown task.
func (t Task) Needs() []Kind {
	switch t {
	case BitwardenToPass, PassToBitwarden:
		return []Kind{Bitwarden, ProtonPass}
	case DedupeBitwarden:
		return []Kind{Bitwarden}
	case DedupePass:
		return []Kind{ProtonPass}
	}
	return nil
}

// Run performs a task on raw export files, given in any order.
func Run(task Task, files ...[]byte) (res *Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res = nil
			if ue, ok := r.(UserError); ok {
				err = ue
				return
			}
			// Don't pass the panic value on: it could quote vault contents.
			err = UserError("Something in this export couldn't be processed. Nothing was changed.")
		}
	}()
	needs := task.Needs()
	if needs == nil {
		return nil, UserError("Unknown task.")
	}
	got := map[Kind]*Export{}
	for _, f := range files {
		e, err := Load(f)
		if err != nil {
			return nil, err
		}
		got[e.Kind] = e
	}
	var missing []string
	for _, k := range needs {
		if got[k] == nil {
			missing = append(missing, k.String())
		}
	}
	if len(missing) > 0 {
		return nil, UserError("Still missing: " + strings.Join(missing, " and ") + " export.")
	}
	switch task {
	case BitwardenToPass:
		return bitwardenToPass(got[Bitwarden], got[ProtonPass])
	case PassToBitwarden:
		return passToBitwarden(got[ProtonPass], got[Bitwarden])
	case DedupeBitwarden:
		return dedupeBitwarden(got[Bitwarden])
	default:
		return dedupePass(got[ProtonPass])
	}
}

func bitwardenFile(folders any, items []any) []byte {
	if folders == nil {
		folders = []any{}
	}
	if items == nil {
		items = []any{}
	}
	return []byte(encode(newObject("encrypted", false, "folders", folders, "items", items), true, false))
}

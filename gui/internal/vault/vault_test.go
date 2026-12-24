package vault

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func generate(t *testing.T, seed int) (dir string, bw, pass []byte) {
	t.Helper()
	dir = t.TempDir()
	python(t, dir, "../../testdata/generate.py", dir, fmt.Sprint(seed))
	return dir, read(t, dir, "bitwarden.json"), read(t, dir, "protonpass.zip")
}

func read(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func python(t *testing.T, dir, script string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is needed to compare with the scripts")
	}
	script, _ = filepath.Abs(script)
	cmd := exec.Command("python3", append([]string{"-B", script}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return string(out)
}

func normalize(t *testing.T, data []byte) string {
	t.Helper()
	if bytes.HasPrefix(data, []byte("PK")) {
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil || len(z.File) != 1 || z.File[0].Name != "Proton Pass/data.json" {
			t.Fatalf("unexpected zip layout: %v", err)
		}
		r, _ := z.File[0].Open()
		data, _ = io.ReadAll(r)
	}
	v, err := parseJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	return encode(v, true, false)
}

// number returns the first integer matched by pattern in the script's report.
func number(report, pattern string) int {
	m := regexp.MustCompile(pattern).FindStringSubmatch(report)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// TestMatchesPython runs the Python scripts and this package on the same
// exports, and expects the same file and the same totals.
func TestMatchesPython(t *testing.T) {
	seeds := 40
	if testing.Short() {
		seeds = 3
	}
	for seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			dir, bw, pass := generate(t, seed)
			diffCounts := func(r string) Counts {
				return Counts{
					Kept:           number(r, `Kept (\d+) items`),
					Identical:      number(r, `Skipped (\d+) identical`),
					NonLoginExists: number(r, `Skipped (\d+) notes/cards`),
					TargetNewer:    number(r, `Skipped (\d+) conflicts`),
					TrashOnly:      number(r, `Skipped (\d+) that only match`),
				}
			}
			dedupeCounts := func(r string) Counts {
				logins := number(r, `(\d+) logins and`)
				return Counts{
					KeptLogins: logins,
					Kept:       logins + number(r, `and (\d+) other items kept`),
					Removed:    number(r, `(\d+) duplicates and`),
					Trashed:    number(r, `and (\d+) trashed`),
					Flagged:    number(r, `(\d+) flagged`),
				}
			}
			for _, c := range []struct {
				task   Task
				script string
				args   []string
				counts func(string) Counts
			}{
				{BitwardenToPass, "bw_protonpass_diff.py", []string{"bitwarden.json", "protonpass.zip"}, diffCounts},
				{PassToBitwarden, "protonpass_bw_diff.py", []string{"protonpass.zip", "bitwarden.json"}, diffCounts},
				{DedupeBitwarden, "bw_dedupe.py", []string{"bitwarden.json"}, dedupeCounts},
				{DedupePass, "protonpass_dedupe.py", []string{"protonpass.zip"}, dedupeCounts},
			} {
				report := python(t, dir, "../../../"+c.script, append(c.args, "-o", "out")...)
				files := [][]byte{pass, bw}
				if len(c.args) == 1 {
					files = map[Task][][]byte{DedupeBitwarden: {bw}, DedupePass: {pass}}[c.task]
				}
				got, err := Run(c.task, files...)
				if err != nil {
					t.Fatalf("%s: %v", c.task, err)
				}
				if a, b := normalize(t, got.Data), normalize(t, read(t, dir, "out")); a != b {
					t.Errorf("%s: the output differs from %s", c.task, c.script)
				}
				want := c.counts(report)
				if strings.Contains(c.script, "diff") {
					// The scripts don't report these.
					got.Counts.Trashed, got.Counts.Conflicts = 0, 0
				}
				if got.Counts != want {
					t.Errorf("%s: counts %+v, want %+v", c.task, got.Counts, want)
				}
			}
		})
	}
}

func TestReportHasNoPasswords(t *testing.T) {
	bw := []byte(`{"items":[
		{"type":1,"name":"A","revisionDate":"2024-01-02T00:00:00Z","login":{"username":"u","password":"SECRET1"}},
		{"type":1,"name":"A","revisionDate":"2024-01-01T00:00:00Z","login":{"username":"u","password":"SECRET2"}},
		{"type":1,"name":"B","revisionDate":"2024-01-02T00:00:00Z","login":{"username":"u","password":"SECRET3"}},
		{"type":1,"name":"B","notes":"SECRET4","revisionDate":"2024-01-01T00:00:00Z","login":{"username":"u","password":"SECRET3"}}]}`)
	r, err := Run(DedupeBitwarden, bw)
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(r.Sections); strings.Contains(s, "SECRET") {
		t.Error("the report contains secrets:", s)
	}
	if len(r.Sections) != 2 || !r.Sections[1].Entries[0].Warn {
		t.Errorf("expected a warning about the lost note: %+v", r.Sections)
	}
}

func zipOf(name, content string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create(name)
	w.Write([]byte(content))
	z.Close()
	return b.Bytes()
}

func TestBadFiles(t *testing.T) {
	const pass = `{"vaults":{"v":{"items":[{"state":1,"data":{"type":"login"}}]}}}`
	valid := zipOf("Proton Pass/data.json", pass)
	defer func(n int64) { maxUnzipped = n }(maxUnzipped)
	maxUnzipped = 1000
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"empty":               {nil, "empty"},
		"csv":                 {[]byte("name,password\nx,y"), "CSV"},
		"other json":          {[]byte(`[1]`), "doesn't look like"},
		"null":                {[]byte(`null`), "doesn't look like"},
		"cut off":             {[]byte(`{"items":[`), "damaged"},
		"encrypted bitwarden": {[]byte(`{"encrypted":true,"data":"x"}`), "encrypted"},
		"pgp":                 {[]byte("-----BEGIN PGP MESSAGE-----\n"), "encrypted"},
		"pgp in zip":          {zipOf("Proton Pass/data.pgp", "x"), "encrypted"},
		"cut off zip":         {valid[:len(valid)-30], "damaged"},
		"unrelated zip":       {zipOf("a.txt", "x"), "no data.json"},
		"bitwarden zip":       {zipOf("data.json", `{"items":[]}`), "attachments"},
		"zip bomb":            {zipOf("data.json", strings.Repeat(" ", 2000)), "too large"},
		"deep nesting":        {[]byte(strings.Repeat("[", 100000)), "can't be read"},
	} {
		_, err := Load(c.data)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want something about %q", name, err, c.want)
		}
	}
	if e, err := Load(valid); err != nil || e.Summary() != (Summary{ProtonPass, 1, 0, 0}) {
		t.Errorf("valid zip: %v", err)
	}
	if e, err := Load([]byte("\xef\xbb\xbf" + pass)); err != nil || e.Kind != ProtonPass {
		t.Errorf("data.json with a BOM: %v", err)
	}
	if _, err := Run(BitwardenToPass, valid); err == nil || !strings.Contains(err.Error(), "Bitwarden") {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Run(BitwardenToPass, []byte(`{"items":[]}`), []byte(`{"vaults":{}}`)); err == nil {
		t.Error("an empty target should be refused")
	}
	// Odd shapes must not crash the app.
	for _, s := range []string{`{"items":[null,1,{},{"type":1},{"type":1,"login":[]}]}`, `{"vaults":{"a":null,"b":{"items":[null,{},{"state":1},{"state":1,"data":{"type":"login"}},{"state":1,"data":{"type":"login"}}]}}}`} {
		for _, task := range []Task{DedupeBitwarden, DedupePass} {
			Run(task, []byte(s))
		}
	}
}

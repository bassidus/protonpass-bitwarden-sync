package vault

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
)

type Kind string

const (
	Bitwarden  Kind = "bitwarden"
	ProtonPass Kind = "protonpass"
)

func (k Kind) String() string {
	if k == Bitwarden {
		return "Bitwarden"
	}
	return "Proton Pass"
}

// UserError is a problem with the input, worded for the person using the app.
type UserError string

func (e UserError) Error() string { return string(e) }

// maxUnzipped guards against a zip that expands to fill the memory.
var maxUnzipped int64 = 512 << 20

// Export is a parsed export of either kind.
type Export struct {
	Kind Kind
	root *Object
}

// Load parses an export, recognizing which service it came from by content.
func Load(data []byte) (*Export, error) {
	if len(data) == 0 {
		return nil, UserError("This file is empty. Try exporting your vault again.")
	}
	zipped := bytes.HasPrefix(data, []byte("PK"))
	if zipped {
		var err error
		if data, err = unzip(data); err != nil {
			return nil, err
		}
	}
	if isPGP(data) {
		return nil, errPGP
	}
	v, err := parseJSON(data)
	if err != nil {
		return nil, UserError("This file can't be read as a vault export. It may be damaged, or in another format such as CSV. Export your vault again and choose JSON.")
	}
	root, _ := v.(*Object)
	if _, ok := root.get("vaults").(*Object); ok {
		return &Export{ProtonPass, root}, nil
	}
	if root.flag("encrypted") {
		return nil, UserError("This Bitwarden export is encrypted. Export again and choose the file format “.json”, not “.json (Encrypted)”.")
	}
	if _, ok := root.get("items").([]any); ok {
		if zipped {
			return nil, UserError("This is a Bitwarden zip with attachments. Export again and choose the file format “.json” instead.")
		}
		return &Export{Bitwarden, root}, nil
	}
	return nil, UserError("This doesn't look like a Bitwarden or Proton Pass export.")
}

const errPGP = UserError("This Proton Pass export is encrypted. Export again and choose the file format JSON, without PGP encryption.")

func isPGP(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(data[:min(len(data), 200)]), []byte("-----BEGIN PGP"))
}

func unzip(data []byte) ([]byte, error) {
	damaged := UserError("This zip file is damaged or incomplete. Export your vault again.")
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, damaged
	}
	for _, f := range z.File {
		if !strings.HasSuffix(f.Name, "data.json") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return nil, damaged
		}
		defer r.Close()
		out, err := io.ReadAll(io.LimitReader(r, maxUnzipped+1))
		if err != nil {
			return nil, damaged
		}
		if int64(len(out)) > maxUnzipped {
			return nil, UserError("The contents of this zip file are too large.")
		}
		return out, nil
	}
	for _, f := range z.File {
		if strings.HasSuffix(f.Name, ".pgp") {
			return nil, errPGP
		}
	}
	return nil, UserError("This zip file isn't a Proton Pass JSON export: there is no data.json in it.")
}

// passItems returns the items of all vaults, in file order.
func (e *Export) passItems() []*Object {
	var out []*Object
	vaults := e.root.obj("vaults")
	for _, id := range vaults.keys {
		out = append(out, vaults.obj(id).objects("items")...)
	}
	return out
}

// Summary says what an export contains, so people can see it's the right file.
type Summary struct {
	Kind    Kind `json:"kind"`
	Logins  int  `json:"logins"`
	Others  int  `json:"others"`
	Trashed int  `json:"trashed"`
}

func (e *Export) Summary() Summary {
	s := Summary{Kind: e.Kind}
	count := func(trashed, login bool) {
		switch {
		case trashed:
			s.Trashed++
		case login:
			s.Logins++
		default:
			s.Others++
		}
	}
	if e.Kind == Bitwarden {
		for _, i := range e.root.objects("items") {
			count(bwTrashed(i), bwIsLogin(i))
		}
	} else {
		for _, i := range e.passItems() {
			count(passTrashed(i), passIsLogin(i))
		}
	}
	return s
}

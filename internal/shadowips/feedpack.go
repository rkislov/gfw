package shadowips

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// Feed templates have no usable HOME_NET. Only a snapshot matching BOTH the
// subscribed catalog and the gateway's local, ordered policy may be bound.
// These files are diagnostics only. VPP still validates all records on load.
type feedManifest struct {
	Format       string `json:"format"`
	Compiler     string `json:"compiler"`
	Mode         string `json:"mode"`
	Home         string `json:"home_net"`
	Source       string `json:"source"`
	PolicySHA256 string `json:"policy_sha256"`
	SourceRules  int    `json:"source_rules"`
	Active       int    `json:"active"`
	Excluded     int    `json:"excluded"`
	Indexed      int    `json:"indexed"`
	Unsupported  int    `json:"unsupported"`
	Files        map[string]struct {
		Magic   string `json:"magic"`
		SHA256  string `json:"sha256"`
		Size    int    `json:"size_bytes"`
		Rules   int    `json:"rules"`
		Records int    `json:"records"`
	} `json:"files"`
}

func feedDigest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// BindFeed accepts a ZIP digest obtained from the authenticated catalog and
// the digest of the local rules (never reuse the remote value for the latter).
func BindFeed(src io.Reader, home netip.Prefix, policySHA, zipSHA string) (map[string][]byte, error) {
	if src == nil || !home.IsValid() || !home.Addr().Is4() || home != home.Masked() || home.Bits() == 0 {
		return nil, errors.New("explicit IPv4 home network required")
	}
	if _, err := hex.DecodeString(policySHA); len(policySHA) != 64 || err != nil {
		return nil, errors.New("expected local policy SHA-256")
	}
	const limit = 70 << 20
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > limit || feedDigest(raw) != zipSHA {
		return nil, errors.New("wrong GFW ZIP size or SHA-256")
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	kinds := map[string]string{"dns.bin": "GFD1", "tls.bin": "GFT1", "host.bin": "GFH8", "uri.bin": "GFU8"}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		if files[f.Name] != nil || !f.Mode().IsRegular() || (kinds[f.Name] == "" && f.Name != "manifest.json" && f.Name != "rules/LICENSE" && f.Name != "rules/BSD-License.txt") {
			return nil, errors.New("unexpected or repeated GFW ZIP entry")
		}
		files[f.Name] = f
	}
	if files["rules/LICENSE"] == nil {
		return nil, errors.New("missing ET Open notice")
	}
	read := func(name string, max int) ([]byte, error) {
		f := files[name]
		if f == nil || f.UncompressedSize64 > uint64(max) {
			return nil, fmt.Errorf("missing or oversized %s", name)
		}
		r, e := f.Open()
		if e != nil {
			return nil, e
		}
		defer r.Close()
		b, e := io.ReadAll(io.LimitReader(r, int64(max)+1))
		if e != nil || len(b) > max {
			return nil, fmt.Errorf("invalid %s", name)
		}
		return b, nil
	}
	encoded, err := read("manifest.json", 65536)
	if err != nil {
		return nil, err
	}
	var m feedManifest
	if json.Unmarshal(encoded, &m) != nil || m.Format != "gfw-vpp-shadow-v1" || m.Mode != "shadow" || m.Source != "et-open" || m.Home != "bind-ipv4-locally" || m.PolicySHA256 != policySHA || len(m.Files) != len(kinds) ||
		m.Active < 1 || m.SourceRules < m.Active || m.SourceRules > 1<<24 || m.Excluded != m.SourceRules-m.Active || m.Indexed < 1 || m.Indexed > m.Active || m.Unsupported != m.Active-m.Indexed {
		return nil, errors.New("incompatible GFW snapshot or local policy mismatch")
	}
	var maxURI byte
	switch m.Compiler {
	case "gfw-dev219-et8-v1", "gfw-dev221-et8-v1", "gfw-dev222-et8-v1":
		maxURI = '8'
	case "gfw-dev226-et8-v1", "gfw-dev227-et8-v1":
		maxURI = '9'
	case "gfw-dev232-et8-v1":
		maxURI = 'A'
	case "gfw-dev236-et8-v1":
		maxURI = 'B'
	default:
		return nil, errors.New("unsupported GFW snapshot compiler")
	}
	images := make(map[string][]byte)
	total := 0
	for name, magic := range kinds {
		index := m.Files[name]
		b, err := read(name, 16<<20)
		if err != nil {
			return nil, err
		}
		records := index.Rules
		if name == "uri.bin" {
			records += m.Files["host.bin"].Rules
			if (index.Magic == "GFU9" || index.Magic == "GFUA" || index.Magic == "GFUB") && index.Magic[3] <= maxURI {
				magic = index.Magic
			}
		}
		if len(b) <= 20 || index.Size != len(b) || index.Magic != magic || string(b[:4]) != magic || index.SHA256 != feedDigest(b) ||
			index.Rules < 1 || index.Rules > 65536 || records > 65536 || index.Records != records || int(binary.BigEndian.Uint32(b[4:])) != records ||
			int(binary.BigEndian.Uint32(b[8:])) != m.Active-records || !bytes.Equal(b[12:20], make([]byte, 8)) {
			return nil, fmt.Errorf("inconsistent %s template", name)
		}
		total += index.Rules
		copy(b[12:16], home.Addr().AsSlice())
		b[16] = byte(home.Bits())
		images[name] = b
	}
	if total != m.Indexed {
		return nil, errors.New("inconsistent GFW coverage")
	}
	return images, nil
}

package agent

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/rkislov/gfw/internal/netconfig"
)

const sdwanProfilesPath = "/usr/share/gfw/integrations/sd-wan/profiles.json"

type sdwanProfile struct {
	Name   string          `json:"name"`
	Policy netconfig.SDWAN `json:"policy"`
}

// Templates are copied into a revision. Package updates never change live SLA.
func sdwanProfiles(path string) []sdwanProfile {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return nil
	}
	b, err := os.ReadFile(path)
	var profiles []sdwanProfile
	if err != nil || json.Unmarshal(b, &profiles) != nil || len(profiles) > 32 {
		return nil
	}
	for _, p := range profiles {
		if strings.TrimSpace(p.Name) == "" || len(p.Name) > 120 || !p.Policy.Valid(5000) {
			return nil
		}
	}
	return profiles
}

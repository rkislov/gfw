package ids

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/rkislov/gfw/internal/inspection"
)

type InspectionStatus struct {
	Profile inspection.Profile `json:"profile"`
	Queue   int                `json:"queue"`
	Running bool               `json:"running"`
	Stats   *QueueStatus       `json:"stats,omitempty"`
	Files   *FileActivity      `json:"files,omitempty"`
}

func ValidateProfiles(c Config, profiles []inspection.Profile) error {
	for _, p := range profiles {
		if p.ID() == 0 {
			return errors.New("неизвестный профиль проверки Suricata")
		}
		if !p.Inspect() {
			continue
		}
		if !c.Inline() {
			return errors.New("для проверки правил МСЭ включите и подтвердите Suricata в режиме IPS")
		}
		if p.Files != "off" && c.FileIOC == nil {
			return errors.New("правила МСЭ используют файловые IOC. Выберите и примените снимок в настройках Suricata")
		}
		if p.Signatures != "off" && c.ET == nil {
			found := false
			for line := range strings.SplitSeq(c.Rules, "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.HasPrefix(line, "#") {
					found = true
					break
				}
			}
			if !found {
				return errors.New("для профиля МСЭ нужны локальные сигнатуры Suricata или подписка ET")
			}
		}
	}
	return nil
}

// Only rewrite the leading action token of validated local and ET rules.
// File hash rules are appended separately and have their own verdict.
func signatureActions(text, action string) string {
	if action == "policy" || action == "" {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	for line := range strings.SplitAfterSeq(text, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if end := strings.IndexAny(trimmed, " \t"); end > 0 && (trimmed[:end] == "alert" || trimmed[:end] == "drop") {
			line = action + trimmed[end:]
		}
		out.WriteString(line)
	}
	return out.String()
}

func profileConfig(c Config, p inspection.Profile) Config {
	if p.Signatures == "off" {
		c.Rules = ""
		c.ET = nil
		c.AutoET = false
	}
	if p.Files == "off" {
		c.FileIOC = nil
		c.AutoIOC = false
	}
	return c
}

func profileHash(c Config, p inspection.Profile) string {
	hash := RuleHash(c)
	if !p.Inspect() {
		return hash
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(hash+"/"+p.Signatures+"/"+p.Files)))
}

package policy

import "errors"

func validateLogging(c Config, r Rule) error {
	switch r.LogMode {
	case "":
		return nil // legacy per-packet NFLOG
	case "off":
	case "start", "session":
		if !c.Stateful || r.Action != "accept" {
			return errors.New("журнал соединений доступен только при разрешении трафика с отслеживанием состояний")
		}
	default:
		return errors.New("неизвестный режим журналирования")
	}
	if r.LogRequired || r.FastPath {
		return errors.New("для выбора режима журнала укажите обычную обработку трафика")
	}
	return nil
}

func (c *Config) RequiresRuleV21() bool {
	if c != nil {
		for _, r := range c.Rules {
			if r.LogMode != "" {
				return true
			}
		}
	}
	return false
}

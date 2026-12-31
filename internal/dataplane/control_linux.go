package dataplane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// A fresh nonce binds confirmation to a single live child. Confirmation
// does not persist across process restarts or change the Linux policy.
func Signal(action, token string) error {
	if action != "confirm" && action != "stop" {
		return errors.New("неизвестная операция")
	}
	if _, e := hex.DecodeString(token); len(token) != 32 || e != nil {
		return errors.New("нужен идентификатор запущенной пробы")
	}
	b, e := os.ReadFile(Dir + "/trial")
	if e != nil || string(b) != token {
		return errors.New("проба устарела")
	}
	return os.WriteFile(Dir+"/"+action+"-"+token, []byte("1"), 0600)
}
func ReadConfig(path string) (Config, error) {
	var c Config
	f, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer f.Close()
	if st, e := f.Stat(); e != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
		return c, errors.New("нужен файл до 16 МиБ")
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return c, e
	}
	if d.Decode(new(any)) != io.EOF {
		return c, errors.New("лишние данные профиля")
	}
	return c, nil
}
func Serve(ctx context.Context, c Config, lease func() bool, ttl time.Duration) error {
	p, e := Compile(c)
	if e != nil {
		return e
	}
	if ttl < 5*time.Second || ttl > 5*time.Minute {
		return errors.New("срок пробы от 5 до 300 секунд")
	}
	if c.HA && (lease == nil || !lease()) {
		return errors.New("нет разрешения арбитра HA")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if c.HA {
		go func() {
			tick := time.NewTicker(2 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if !lease() {
						cancel()
						return
					}
				}
			}
		}()
	}
	return run(ctx, c, p, func(ctx context.Context) error {
		b := make([]byte, 16)
		if _, e := rand.Read(b); e != nil {
			return e
		}
		token := hex.EncodeToString(b)
		if e := os.WriteFile(Dir+"/trial", []byte(token), 0600); e != nil {
			return e
		}
		defer os.Remove(Dir + "/trial")
		confirm, stop := Dir+"/confirm-"+token, Dir+"/stop-"+token
		defer os.Remove(confirm)
		defer os.Remove(stop)
		fmt.Printf("Проба %s. После проверки доступа выполните gfw-agent dataplane confirm %s\n", ttl, token)
		until := time.Now().Add(ttl)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		confirmed := false
		start := time.Now().UnixMilli()
		defer os.Remove(sampleFile)
		expected := expectedModule(p)
		var ips ipsReadiness
		for {
			select {
			case <-ctx.Done():
				return fmt.Errorf("проба остановлена, проверьте VPP и арбитр HA: %w", ctx.Err())
			case <-ticker.C:
				if _, e := os.Stat(stop); e == nil {
					return nil
				}
				if !confirmed {
					if !time.Now().Before(until) {
						return errors.New("нет подтверждения, транзит остановлен")
					}
					if _, e := os.Stat(confirm); e == nil {
						confirmed = true
					}
				}
				if c.Inline != nil {
					if err := checkPlacement(ctx, c); err != nil {
						return err
					}
					if p.RequireIPS {
						if err := ips.check(ctx); err != nil {
							return err
						}
					}
					if err := fabricGuard(ctx); err != nil {
						return err
					}
				}
				line, e := ctl(ctx, "show interface")
				if e != nil {
					return e
				}
				if c.Inline != nil {
					if e := checkModule(ctx, expected); e != nil {
						return e
					}
					if c.Engine != afInline {
						bindings, e := ctl(ctx, "show acl-plugin interface")
						if e != nil {
							return e
						}
						for _, step := range p.Bindings {
							if !bound(line, bindings, step) {
								return fmt.Errorf("потеряна привязка выходной ACL %s", step.Side)
							}
						}
					}
				}
				if e := snapshot(line, p, c, start, confirmed); e != nil {
					return e
				}
			}
		}
	})
}

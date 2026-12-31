package dataplane

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
)

func imageCount(data []byte) int {
	width := entrySize
	if len(data) >= 8 && string(data[:4]) == "GFW2" {
		width = 128
	}
	return (len(data) - 8) / width
}

// Both inline modes require two egress policies. Verify before
// activation and during service, including after the operator confirms it.
type moduleState struct {
	counts, images, guard, l7 string
	async                     bool
}

func expectedModule(p Plan) moduleState {
	if len(p.Bindings) != 2 || len(p.Bindings[0].image) == 0 || len(p.Bindings[1].image) == 0 {
		return moduleState{}
	}
	wan, lan := p.Bindings[1].image, p.Bindings[0].image
	want := moduleState{guard: p.ReturnOnly, counts: fmt.Sprintf("GFW audit wan %d lan %d", imageCount(wan), imageCount(lan)), images: moduleImages(wan, lan)}
	want.async = os.Getenv("GFW_AUDIT_ASYNC") == "1"
	if len(p.l7) > 0 {
		want.l7 = fmt.Sprintf("GFW L7 %x", sha256.Sum256(p.l7))
	}
	return want
}

func (want moduleState) check(ctx context.Context, query func(context.Context, string) (string, error)) error {
	if want.images == "" {
		return fmt.Errorf("неполная политика выходного аудита VPP")
	}
	if want.guard != "" {
		if out, e := query(ctx, "show gfw audit return-only"); e != nil || out != "GFW return "+want.guard {
			return fmt.Errorf("VPP не подтвердил проверку ответного трафика")
		}
	}
	out, err := query(ctx, "show gfw audit")
	if err != nil || out != want.counts {
		return fmt.Errorf("не подтверждены выходной аудит и обе ACL модуля GFW. Проверьте версию gfw_audit_plugin.so")
	}
	out, err = query(ctx, "show gfw audit images")
	if err != nil || out != want.images {
		return fmt.Errorf("содержимое или порядок выходных правил VPP не совпадает с политикой GFW")
	}
	if want.l7 != "" {
		if out, err = query(ctx, "show gfw l7"); err != nil || out != want.l7 {
			return fmt.Errorf("VPP не подтвердил контрольную сумму политики L7")
		}
	}
	if want.async {
		if out, err = query(ctx, "show gfw wal"); err != nil || out != "GFW WAL async" {
			return fmt.Errorf("VPP не подтвердил асинхронный режим журнала")
		}
	}
	return nil
}

func moduleImages(wan, lan []byte) string {
	digest := func(a []byte) string {
		if len(a) == 0 {
			return "-"
		}
		return fmt.Sprintf("%x", sha256.Sum256(a))
	}
	return "GFW images wan " + digest(wan) + " lan " + digest(lan)
}

func loadModuleImage(ctx context.Context, dir, name string, image []byte, command, want string, send func(context.Context, string) (string, error)) error {
	path := dir + "/policy-" + name
	// Replace a stale file from a killed VPP without following symlinks.
	f, err := os.CreateTemp(dir, "policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(image)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	defer os.Remove(path)
	out, err := send(ctx, command)
	if err != nil || out != want {
		return fmt.Errorf("VPP не подтвердил политику модуля GFW %s: %.120s", name, out)
	}
	return nil
}

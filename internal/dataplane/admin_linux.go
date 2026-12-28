package dataplane

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
)

const Profile = "/etc/gfw/dataplane.json"

func View() Inventory {
	a := Inspect()
	a.Live = Counters()
	b, _ := os.ReadFile(Dir + "/trial")
	if len(b) == 32 {
		a.Trial = string(b)
	}
	st, e := os.Lstat(Profile)
	if e != nil {
		a.Note = "Профиль /etc/gfw/dataplane.json не установлен"
		return a
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		a.Note = "Профиль должен принадлежать root и быть защищён от записи"
		return a
	}
	c, e := ReadConfig(Profile)
	if e == nil {
		_, e = Compile(c)
	}
	if e == nil {
		e = a.CheckCPU(c.CPU)
	}
	if e == nil && c.Inline != nil {
		e = a.checkFabric(c)
	}
	if e != nil {
		a.Note = e.Error()
		return a
	}
	if _, err := os.Stat("/run/netns/" + Namespace); err != nil {
		a.Note = "Подготовьте отдельное пространство gfw-fast"
		return a
	}
	if !a.VPP {
		a.Note = "Установите VPP"
		return a
	}
	a.Ready = c.Engine
	return a
}
func Control(ctx context.Context, action, id string) error {
	if action == "confirm" || action == "stop" {
		return Signal(action, id)
	}
	if action != "start" {
		return errors.New("неизвестное действие")
	}
	v := View()
	if v.Ready == "" || v.Trial != "" || id != v.Ready {
		return errors.New("проверьте профиль и состояние VPP")
	}
	if e := exec.CommandContext(ctx, "/usr/bin/systemctl", "start", "gfw-dataplane.service").Run(); e != nil {
		return errors.New("не удалось запустить gfw-dataplane.service")
	}
	return nil
}

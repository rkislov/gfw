package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/rkislov/gfw/internal/dataplane"
	"github.com/rkislov/gfw/internal/l7"
	"github.com/rkislov/gfw/internal/netconfig"
	"github.com/rkislov/gfw/internal/tuning"
	bench "github.com/rkislov/gfw/scripts/qualification/dataplane"
)

func init() {
	if len(os.Args) < 2 || os.Args[1] != "dataplane" {
		return
	}
	if e := fast(os.Args[2:]); e != nil {
		log.Fatal(e)
	}
	os.Exit(0)
}

func fast(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("dataplane inventory | bench linux|flow|af-xdp|af-packet|all | plan FILE | run FILE [5..300] | confirm ID | stop ID | sensor FILE CPU CPU | ndpi")
	}
	if args[0] == "inventory" {
		return json.NewEncoder(os.Stdout).Encode(dataplane.Inspect())
	}
	if args[0] == "run" || args[0] == "ndpi" {
		if !tuning.ReservePanelCPU().Active {
			return fmt.Errorf("нет резерва для панели")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if args[0] == "ndpi" {
		enc := json.NewEncoder(os.Stdout)
		return l7.ObserveMirror(ctx, func(v l7.Class) { _ = enc.Encode(v) })
	}
	if len(args) < 2 {
		return fmt.Errorf("укажите путь профиля или идентификатор пробы")
	}
	switch args[0] {
	case "bench":
		if len(args) != 2 {
			return fmt.Errorf("укажите только движок")
		}
		return bench.Run(ctx, args[1])
	case "confirm", "stop":
		return dataplane.Signal(args[0], args[1])
	case "plan", "run", "sensor":
		c, e := dataplane.ReadConfig(args[1])
		if e != nil {
			return e
		}
		if args[0] == "plan" {
			p, e := dataplane.Compile(c)
			if e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(p)
		}
		if args[0] == "sensor" {
			if !c.Mirror || len(args) != 4 {
				return fmt.Errorf("включите mirror и укажите два CPU")
			}
			m, e := strconv.Atoi(args[2])
			if e != nil {
				return e
			}
			w, e := strconv.Atoi(args[3])
			if e != nil {
				return e
			}
			out, e := dataplane.Inspect().SensorYAML(c.CPU, m, w)
			if e != nil {
				return e
			}
			fmt.Print(out)
			return nil
		}
		ttl := 90
		if len(args) > 2 {
			ttl, e = strconv.Atoi(args[2])
			if e != nil || ttl < 5 || ttl > 300 {
				return fmt.Errorf("срок от 5 до 300 секунд")
			}
		}
		return dataplane.Serve(ctx, c, netconfig.HasLease, time.Duration(ttl)*time.Second)
	}
	return fmt.Errorf("неизвестная команда dataplane")
}

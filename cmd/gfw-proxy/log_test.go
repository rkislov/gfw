package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestAccessWindow(t *testing.T) {
	a := &accessLog{}
	fmt.Fprint(a, "unrelated diagnostics\nGFW 192.0.2.1 GET ")
	fmt.Fprint(a, "403 15\nGFW bad GET 403 30\n", strings.Repeat("x", 700), "\n")
	for i := 0; i < 90; i++ {
		fmt.Fprint(a, "GFW 2001:db8::1 POST 200 10\n")
	}
	v := a.snapshot()
	if v.Requests != 91 || v.Failures != 1 || v.Bytes != 915 || len(v.Recent) != 80 || v.Recent[0].Client != "2001:db8::1" {
		t.Fatal(v)
	}
}
func TestStatsCSV(t *testing.T) {
	raw := "# pxname,svname,status,scur,stot,check_status,\nsite_x,FRONTEND,OPEN,1,2,,\npool_web,srv_a,UP,2,3,L7OK,\n"
	rows := readHealth(strings.NewReader(raw))
	if len(rows) != 1 || rows[0].Server != "a" || rows[0].Check != "L7OK" {
		t.Fatal(rows)
	}
	if len(readHealth(strings.NewReader("a,b\n1,2\n"))) != 0 {
		t.Fatal("invalid stats")
	}
}

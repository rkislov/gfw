package server

import (
	"github.com/rkislov/gfw/internal/policy"
	"testing"
)

func TestLockedSnapshots(t *testing.T) {
	s := Server{}
	l := policy.SystemLists[2]
	src := policy.AddressSource{Kind: "https", Name: l.URL(), Data: []byte{32, 192, 0, 2, 1}, Count: 1}
	id := l.GroupID("ipv4")
	makeConfig := func(a policy.AddressSource) policy.Config {
		a.IntervalMinutes = 360
		return policy.Config{AddressGroups: []policy.AddressGroup{{ID: id, Name: l.Name + " · IPv4", Family: "ipv4", Sources: []policy.AddressSource{a}}}}
	}
	next := makeConfig(src)
	old := policy.Default()
	if s.verifySystemLists(old, next) {
		t.Fatal("unverified source accepted")
	}
	s.systemSnapshots.Store(id, systemDigest(src))
	if !s.verifySystemLists(old, next) {
		t.Fatal("verified source rejected")
	}
	s.systemSnapshots.Delete(id)
	if !s.verifySystemLists(next, next) {
		t.Fatal("cannot reopen offline")
	}
	src.Data = []byte{32, 192, 0, 2, 2}
	if s.verifySystemLists(next, makeConfig(src)) {
		t.Fatal("edited snapshot accepted")
	}
}

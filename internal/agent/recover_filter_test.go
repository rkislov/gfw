package agent

import "testing"

func TestReadbackRestart(t *testing.T) {
	m, b, dir := testManager(t)
	rec, err := m.Apply(req("change-0190"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Confirm(rec.ID); err != nil {
		t.Fatal(err)
	}
	m.Close()
	b.failCheck = true // Even a check-only delete batch can invalidate live verdicts.
	n := b.replaces
	for i := 0; i < 100; i++ {
		a, e := NewManager(dir, b, m.safety)
		if e != nil {
			t.Fatal(e)
		}
		a.validateLAN = func() error { return nil }
		e = a.Recover()
		a.Close()
		if e != nil || b.replaces != n {
			t.Fatal(i, e, b.replaces)
		}
	}
}
func TestRecoveryDriftAndDynamicSets(t *testing.T) {
	m, b, _ := testManager(t)
	want := Snapshot{true, "compiled"}
	m.j.Confirmed = &want
	b.live = Snapshot{true, "normalized"}
	m.j.ConfirmedReadback = tableReadback(want, b.live)
	check := func(n int) {
		t.Helper()
		if err := m.recoverFilter(); err != nil || b.replaces != n {
			t.Fatal(err, b.replaces, n)
		}
	}
	check(0)
	b.live.Rules += " drift"
	check(1)
	b.live = Snapshot{}
	check(2)
	m.j.Pending = &pending{}
	check(3)
	m.j.Pending = nil
	want.Rules = "portal_0123456789abcdef"
	b.live = want
	check(4)
}

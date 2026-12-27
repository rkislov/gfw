package server

import "testing"

func TestVolumeLabel(t *testing.T) {
	for n, want := range map[uint64]string{
		0: "0\u00a0Б", 1023: "1023\u00a0Б", 1024: "1\u00a0КиБ", 1<<20 - 1: "1\u00a0МиБ",
		671308424: "640,21\u00a0МиБ", 717468740: "684,23\u00a0МиБ", 2 << 30: "2\u00a0ГиБ", ^uint64(0): "16\u00a0ЭиБ",
	} {
		if got := volumeLabel(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

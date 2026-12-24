package ids

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/rkislov/gfw/internal/feed"
)

// FileActivity covers the current sensor generation, including passive links.
// A file can generate multiple alerts when several hashes match.
type FileActivity struct {
	Hashes     int    `json:"hashes"`
	Started    int64  `json:"started"`
	Hashed     uint64 `json:"hashed"`
	Incomplete uint64 `json:"incomplete"`
	Alerts     uint64 `json:"alerts"`
	LastFile   int64  `json:"last_file,omitempty"`
	LastAlert  int64  `json:"last_alert,omitempty"`
}

type fileCounters struct {
	config                     *FileIOC
	hashes                     int
	started                    int64
	hashed, incomplete, alerts atomic.Uint64
	lastFile, lastAlert        atomic.Int64
}

func (f *fileCounters) addTo(out *FileActivity) {
	out.Hashed += f.hashed.Load()
	out.Incomplete += f.incomplete.Load()
	out.Alerts += f.alerts.Load()
	out.LastFile = max(out.LastFile, f.lastFile.Load())
	out.LastAlert = max(out.LastAlert, f.lastAlert.Load())
}

// Only retain counters. File names, HTTP headers and hashes never enter the event store.
type fileInfo struct {
	State  string `json:"state"`
	Gaps   bool   `json:"gaps"`
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

func (f *fileCounters) observe(proto string, info fileInfo) {
	if f == nil || f.config == nil || proto != "http" && proto != "http1" {
		return
	}
	for algo, hash := range map[string]string{"md5": info.MD5, "sha1": info.SHA1, "sha256": info.SHA256} {
		if info.State == "CLOSED" && !info.Gaps && f.config.Lists[algo] != "" && feed.ValidHash(algo, hash) {
			f.hashed.Add(1)
			f.lastFile.Store(time.Now().Unix())
			return
		}
	}
	f.incomplete.Add(1)
}

func (f *fileCounters) alert(e Alert) {
	if f != nil && f.config != nil && e.SID >= 3980001 && e.SID <= 3980003 && strings.HasPrefix(e.Message, "Security Feed: файловый IOC ") {
		f.alerts.Add(1)
		f.lastAlert.Store(time.Now().Unix())
	}
}

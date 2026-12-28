package tuning

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var queueAction = regexp.MustCompile(`^(rx|tx|txrx|rxtx|input|output)[.-]([0-9]+)$`)
var virtDevice = regexp.MustCompile(`^virtio[0-9]+$`)

// virtio-net exposes MSI-X vectors at the parent PCI device. Accept only
// the directly attached device and vectors named for this exact NIC.
func vectorDir(base string) (string, string) {
	path, err := filepath.EvalSymlinks(base + "/device")
	if err != nil {
		return "", ""
	}
	virt := ""
	if virtDevice.MatchString(filepath.Base(path)) {
		virt = filepath.Base(path)
		path = filepath.Dir(path)
	}
	return filepath.Join(path, "msi_irqs"), virt
}

func vectorQueue(n, virt, action string, rx, tx int) (int, bool) {
	left, ok := strings.CutPrefix(action, n+"-")
	if !ok && virt != "" {
		left, ok = strings.CutPrefix(action, virt+"-")
	}
	if !ok {
		return 0, false
	}
	parts := queueAction.FindStringSubmatch(strings.ToLower(left))
	if parts == nil {
		return 0, false
	}
	id, e := strconv.Atoi(parts[2])
	if e != nil {
		return 0, false
	}
	limit := min(rx, tx)
	switch parts[1] {
	case "rx", "input":
		limit = rx
	case "tx", "output":
		limit = tx
	}
	return id, id < limit
}

func validVector(n, irq string) bool {
	base := "/sys/class/net/" + n
	dir, virt := vectorDir(base)
	if dir == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, irq)); err != nil {
		return false
	}
	rx, _ := filepath.Glob(base + "/queues/rx-*")
	tx, _ := filepath.Glob(base + "/queues/tx-*")
	_, ok := vectorQueue(n, virt, sys("/sys/kernel/irq/"+irq+"/actions"), len(rx), len(tx))
	return ok
}

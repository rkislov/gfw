package bench

import (
	"os"
	"strconv"
	"testing"

	"github.com/rkislov/gfw/internal/ids"
)

func writeIPSAffinity(t *testing.T) {
	t.Helper()
	for slot, profile := range []string{"ips", "ioc"} {
		body, err := ids.IPSAffinityYAML(slot)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			if err = os.WriteFile("/tmp/"+profile+"-cpu.yaml", []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Inspect the live kernel masks before opening the forwarding path.
func TestWorkerAffinity(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_IPS_CPUS") == "" || os.Getenv("GFW_LAB_IPS_PID") == "" {
		t.Skip("isolated IPS lab only")
	}
	for slot, env := range []string{"GFW_LAB_IPS_PID", "GFW_LAB_IOC_PID"} {
		pid, err := strconv.Atoi(os.Getenv(env))
		if err != nil || pid <= 1 {
			t.Fatal("missing process", env)
		}
		if err = ids.VerifyIPSAffinity(pid, slot); err != nil {
			t.Fatal(env, err)
		}
	}
}

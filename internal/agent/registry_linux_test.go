package agent

import (
	"encoding/binary"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"github.com/rkislov/gfw/internal/policy"
)

func TestLargeRegistryNFT(t *testing.T) {
	if os.Getenv("GFW_L7_FORWARD") != "isolated" {
		t.Skip("requires disposable Linux container")
	}
	path, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	n := NFT{Path: path}
	values := make([]netip.Prefix, 337359)
	for i := range values {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(0x1000000+i*8000))
		values[i] = netip.PrefixFrom(netip.AddrFrom4(b), 32)
	}
	data, err := policy.PackIPv4(values)
	if err != nil {
		t.Fatal(err)
	}
	c := policy.Default()
	c.AddressGroups = []policy.AddressGroup{{ID: "registry", Name: "Список блокировок РКН", Family: "ipv4", Sources: []policy.AddressSource{{Kind: "https", Name: policy.RegistryURL, Data: data, Count: len(values)}}}}
	text, err := policy.CompileManaged(c, policy.Safety{LANInterface: "left", ManagementPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("encoded", len(data), "compiled", len(text))
	if err = n.Replace(Snapshot{Exists: true, Rules: text}); err != nil {
		t.Fatal(err)
	}
	snap, err := n.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("snapshot", len(snap.Rules))
	if err = n.Check(snap); err != nil {
		t.Fatal(err)
	}
}

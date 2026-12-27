package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/policy"
)

func TestDualStackRegistry(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("192.0.2.1\n")
	for i := 0; i < 90000; i++ {
		fmt.Fprintf(&buf, "2001:db8:%x::%x\n", i>>16, i&65535)
	}
	v, err := parseAddressSource(buf.Bytes(), "https", policy.RegistryURL, "ipv6")
	if err != nil || v.Source.Count != 90000 || v.Other != 1 || v.Source.Data[0] != 0 || len(v.Sample) != 6 {
		t.Fatal(err, v.Source.Count)
	}
	if sourceLimit("https", policy.RegistryURL) <= maxSourceFile || sourceLimit("file", policy.RegistryURL) != maxSourceFile || sourceLimit("https", policy.RegistryURL+".example") != maxSourceFile {
		t.Fatal("registry budget")
	}
}

// Optional real dump test. Kernel writes require an isolated network namespace.
func TestRegistryDump(t *testing.T) {
	file := os.Getenv("GFW_REGISTRY_DUMP")
	if file == "" {
		t.Skip("set GFW_REGISTRY_DUMP to a mixed registry file")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	c := policy.Default()
	for _, family := range []string{"ipv4", "ipv6"} {
		v, err := parseAddressSource(raw, "https", policy.RegistryURL, family)
		if err != nil {
			t.Fatal(err)
		}
		t.Log(family, v.Source.Count, "other", v.Other, "duplicates", v.Duplicates, "packed", len(v.Source.Data))
		c.AddressGroups = append(c.AddressGroups, policy.AddressGroup{ID: "test" + family, Family: family, Name: "РКН " + family, Sources: []policy.AddressSource{v.Source}})
	}
	data, err := json.Marshal(c)
	if err != nil || !fitsFeedDraft(c) {
		t.Fatal("policy size", len(data), err)
	}
	text, err := policy.CompileManaged(c, policy.Safety{LANInterface: "left", ManagementPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("policy", len(data), "compiled", len(text))
	if os.Getenv("GFW_L7_FORWARD") != "isolated" {
		return
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("requires unshare --net")
	}
	path, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	n := agent.NFT{Path: path}
	if err = n.Replace(agent.Snapshot{Exists: true, Rules: text}); err != nil {
		t.Fatal(err)
	}
	snap, err := n.Snapshot()
	if err != nil || !snap.Exists {
		t.Fatal(err)
	}
	t.Log("snapshot", len(snap.Rules))
	if err = n.Check(snap); err != nil {
		t.Fatal(err)
	}
}

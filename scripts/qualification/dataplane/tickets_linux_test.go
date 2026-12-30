package bench

import (
	"net"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
)

// Only for the private veth between Linux and the isolated VPP namespace.
// A fixed source MAC is restored by the output module before transmission.
// Never attach to a management interface or a physical NIC.
func privateTickets(t *testing.T, name string) {
	t.Helper()
	dev, err := netlink.LinkByName(name)
	if err != nil || dev.Type() != "veth" || os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_PATH") == "linux" || name != "wan0" && name != "lan0" {
		t.Fatal("requires private fabric", name, err)
	}
	if _, err = os.Stat("/run/netns/fabric"); err != nil {
		t.Fatal(err)
	}
	nic, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	mac := "02:fe:00:00:00:01"
	if name == "lan0" {
		mac = "02:fe:00:00:00:02"
	}
	if nic.HardwareAddr.String() != mac {
		t.Fatal("unexpected MAC", nic.HardwareAddr)
	}
	// On this link the ticket occupies the last four source MAC octets.
	// Keep local control frames and non-audit marks unchanged.
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "gfw_ticket", Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, 8, asm.Word), // __sk_buff.mark
		asm.Mov.Reg(asm.R3, asm.R2),
		asm.RSh.Imm(asm.R3, 28),
		asm.JNE.Imm(asm.R3, 10, "pass"),
		asm.HostTo(asm.BE, asm.R2, asm.Word),
		asm.StoreMem(asm.RFP, -4, asm.R2, asm.Word),
		asm.Mov.Imm(asm.R2, 8), asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -4),
		asm.Mov.Imm(asm.R4, 4), asm.Mov.Imm(asm.R5, 0), asm.FnSkbStoreBytes.Call(),
		asm.JEq.Imm(asm.R0, 0, "pass"), asm.Mov.Imm(asm.R0, 2), asm.Return(),
		asm.Mov.Imm(asm.R0, -1).WithSymbol("pass"), asm.Return(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	ln, err := link.AttachTCX(link.TCXOptions{Interface: nic.Index, Program: prog, Attach: ebpf.AttachTCXEgress})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
}

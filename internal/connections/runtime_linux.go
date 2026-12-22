//go:build linux

package connections

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/traffic"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
	"os"
)

type entry struct {
	flow   Flow
	raw    []byte
	family byte
}

func attributes(data []byte) (map[uint16][]byte, error) {
	result := map[uint16][]byte{}
	for len(data) > 0 {
		if len(data) < 4 {
			return nil, errors.New("invalid conntrack attributes")
		}
		size := int(binary.NativeEndian.Uint16(data))
		padded := (size + 3) &^ 3
		if size < 4 || padded > len(data) {
			return nil, errors.New("invalid conntrack attribute length")
		}
		kind := binary.NativeEndian.Uint16(data[2:]) & 0x3fff
		result[kind] = data[4:size]
		data = data[padded:]
	}
	return result, nil
}
func request(family byte, operation, flags int) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(1<<8|operation, flags)
	req.AddData(&nl.Nfgenmsg{NfgenFamily: family, Version: nl.NFNETLINK_V0})
	return req
}
func readEntries(safety policy.Safety) ([]entry, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	var entries []entry
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		rows, err := request(family, nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP).Execute(unix.NETLINK_NETFILTER, 0)
		if err != nil {
			return nil, err
		}
		for _, raw := range rows {
			if len(raw) < 4 {
				return nil, errors.New("short conntrack record")
			}
			attrs, err := attributes(raw[4:])
			if err != nil {
				return nil, err
			}
			event, ok := traffic.DecodeConnection(raw)
			if !ok {
				continue
			}
			// A kernel ID makes deletion conditional on the selected connection instance.
			if len(attrs[nl.CTA_ID]) != 4 {
				continue
			}
			hash := sha256.New()
			hash.Write(boot)
			for _, kind := range []uint16{nl.CTA_ID, nl.CTA_ZONE, nl.CTA_TUPLE_ORIG, nl.CTA_TUPLE_REPLY} {
				value := attrs[kind]
				var size [4]byte
				binary.BigEndian.PutUint32(size[:], uint32(len(value)))
				hash.Write(size[:])
				hash.Write(value)
			}
			// Protect every tuple involving the management port, including NAT replies.
			protected := event.Protocol == 6 && (int(event.SourcePort) == safety.ManagementPort || int(event.DestinationPort) == safety.ManagementPort || int(event.ReplySourcePort) == safety.ManagementPort || int(event.ReplyDestinationPort) == safety.ManagementPort)
			timeout := uint32(0)
			if len(attrs[nl.CTA_TIMEOUT]) == 4 {
				timeout = binary.BigEndian.Uint32(attrs[nl.CTA_TIMEOUT])
			}
			state := "UNREPLIED"
			if len(attrs[nl.CTA_STATUS]) == 4 && binary.BigEndian.Uint32(attrs[nl.CTA_STATUS])&2 != 0 {
				state = "REPLIED"
			}
			if event.Protocol == 6 {
				proto, _ := attributes(attrs[nl.CTA_PROTOINFO])
				tcp, _ := attributes(proto[1])
				names := []string{"NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE", "SYN_SENT2"}
				if value := tcp[1]; len(value) == 1 && int(value[0]) < len(names) {
					state = names[value[0]]
				}
			}
			entries = append(entries, entry{Flow{ID: hex.EncodeToString(hash.Sum(nil)), Event: event, Timeout: timeout, State: state, Protected: protected}, raw, family})
		}
	}
	return entries, nil
}
func List(filter Filter, safety policy.Safety) (Snapshot, error) {
	result := Snapshot{Flows: []Flow{}}
	if err := filter.Validate(); err != nil {
		return result, err
	}
	rows, err := readEntries(safety)
	if err != nil {
		return result, err
	}
	for _, row := range rows {
		if filter.Match(row.flow.Event) {
			result.Total++
			if len(result.Flows) < 1000 {
				result.Flows = append(result.Flows, row.flow)
			}
		}
	}
	result.Truncated = result.Total > len(result.Flows)
	return result, nil
}
func Delete(selection Selection, safety policy.Safety) (Result, error) {
	result := Result{}
	rows, err := readEntries(safety)
	if err != nil {
		return result, err
	}
	wanted := map[string]bool{}
	for _, id := range selection.IDs {
		wanted[id] = true
	}
	for _, row := range rows {
		if !wanted[row.flow.ID] {
			continue
		}
		delete(wanted, row.flow.ID)
		if row.flow.Protected {
			result.Protected++
			continue
		}
		attrs, _ := attributes(row.raw[4:])
		req := request(row.family, nl.IPCTNL_MSG_CT_DELETE, unix.NLM_F_ACK)
		for _, kind := range []uint16{nl.CTA_TUPLE_ORIG, nl.CTA_ZONE, nl.CTA_ID} {
			if value := attrs[kind]; len(value) > 0 {
				attr := nl.NewRtAttr(int(kind), value)
				if kind == nl.CTA_TUPLE_ORIG {
					attr.Type |= unix.NLA_F_NESTED
				}
				req.AddData(attr)
			}
		}
		_, err := req.Execute(unix.NETLINK_NETFILTER, 0)
		if errors.Is(err, unix.ENOENT) {
			result.Missing++
		} else if err != nil {
			result.Failed++
		} else {
			result.Deleted++
		}
	}
	result.Missing += len(wanted)
	return result, nil
}

// DeleteLabel targets only states stamped by a specific managed policy rule.
func DeleteLabel(label uint64, safety policy.Safety) (Result, error) {
	entries, err := readEntries(safety)
	if err != nil {
		return Result{}, err
	}
	selection := Selection{}
	for _, entry := range entries {
		attrs, _ := attributes(entry.raw[4:])
		bits := attrs[nl.CTA_LABELS]
		if len(bits) >= 8 && binary.NativeEndian.Uint64(bits[:8]) == label {
			selection.IDs = append(selection.IDs, entry.flow.ID)
		}
	}
	if len(selection.IDs) == 0 {
		return Result{}, nil
	}
	return Delete(selection, safety)
}

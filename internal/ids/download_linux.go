package ids

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/sys/unix"
)

// Reconstruct one HTTP download for offline inspection. Never inject these
// packets into the network or include the original request headers.
func downloadCapture(d Download, port uint16) ([]byte, error) {
	var buf bytes.Buffer
	writer := pcapgo.NewWriter(&buf)
	src, dst := d.Client.AsSlice(), d.Server.AsSlice()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	seq := [2]uint32{300, 700}
	ports := [2]layers.TCPPort{layers.TCPPort(port), 80}
	t := time.Now()
	var err error
	send := func(i int, syn, fin bool, data []byte) {
		if err != nil {
			return
		}
		a, b := src, dst
		if i == 1 {
			a, b = b, a
		}
		var ip gopacket.NetworkLayer = &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: a, DstIP: b}
		if len(a) == 16 {
			eth.EthernetType = layers.EthernetTypeIPv6
			ip = &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: a, DstIP: b}
		}
		tcp := &layers.TCP{SrcPort: ports[i], DstPort: ports[1-i], Seq: seq[i], SYN: syn, FIN: fin, ACK: !syn || i == 1, Window: 65535, PSH: len(data) > 0}
		if tcp.ACK {
			tcp.Ack = seq[1-i]
		}
		if err = tcp.SetNetworkLayerForChecksum(ip); err != nil {
			return
		}
		out := gopacket.NewSerializeBuffer()
		err = gopacket.SerializeLayers(out, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, eth, ip.(gopacket.SerializableLayer), tcp, gopacket.Payload(data))
		if err != nil {
			return
		}
		n := len(out.Bytes())
		t = t.Add(time.Microsecond)
		err = writer.WritePacket(gopacket.CaptureInfo{Timestamp: t, Length: n, CaptureLength: n}, out.Bytes())
		seq[i] += uint32(len(data))
		if syn || fin {
			seq[i]++
		}
	}
	send(0, true, false, nil)
	send(1, true, false, nil)
	send(0, false, false, nil)
	send(0, false, false, []byte("GET /download HTTP/1.1\r\nHost: "+d.Host+"\r\n\r\n"))
	send(1, false, false, fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(d.Data)))
	for off := 0; off < len(d.Data); off += 1400 {
		send(1, false, false, d.Data[off:min(off+1400, len(d.Data))])
		send(0, false, false, nil)
	}
	send(1, false, true, nil)
	send(0, false, true, nil)
	send(1, false, false, nil)
	return buf.Bytes(), err
}

var simpleHost = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)

// The confirmed lists are already validated. Avoid recounting every entry
// on every download, especially when the snapshot contains millions of IOCs.
func hasDownloadIOC(ioc *FileIOC) bool {
	if ioc != nil {
		for _, list := range ioc.Lists {
			if strings.Contains(list, "\n") {
				return true
			}
		}
	}
	return false
}

func (r *Runtime) ScanDownload(ctx context.Context, c Config, d Download) (Verdict, error) {
	var v Verdict
	if !c.Enabled || !d.Client.IsValid() || d.Client.BitLen() != d.Server.BitLen() || !simpleHost.MatchString(d.Host) || len(d.Data) == 0 || len(d.Data) > MaxDownload || (!d.IOC && !d.Signatures) {
		return v, errors.New("неверный запрос проверки загрузки")
	}
	if d.IOC {
		if !hasDownloadIOC(c.FileIOC) {
			return v, errors.New("нет подтверждённого снимка IOC")
		}
		v.Snapshot = c.FileIOC.Snapshot
	} else {
		c.FileIOC = nil
	}
	if !d.Signatures {
		c.ET = nil
		c.Rules = ""
	} else if c.ET == nil && strings.TrimSpace(c.Rules) == "" {
		return v, errors.New("нет подтверждённых сигнатур")
	}
	c.TLSLog = false
	var fs unix.Statfs_t
	if unix.Statfs(r.work, &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		return v, errors.New("для проверки требуется tmpfs")
	}
	return r.downloads.scan(ctx, r, c, d, v)
}

func downloadYAML(c Config, dir string) string {
	// Stage creates private rules owned by root, readable by the sensor group.
	yaml, _, _ := strings.Cut(render(c, dir), "\noutputs:\n")
	yaml = strings.Replace(yaml, "depth: 1mb", "depth: 10mb", 1)
	yaml += `
app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          response-body-limit: 10mb
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: /proc/self/fd/3
      buffer-size: 0
      types:
        - alert:
            payload: no
            packet: no
            metadata: no
        - files:
            force-magic: no
            force-hash: [sha256]
`
	return yaml
}

func (w *downloadWorker) inspect(ctx context.Context, d Download, v Verdict) (Verdict, error) {
	w.seq++
	port, markerPort := w.seq+32768, w.seq+1024
	data, e := downloadCapture(d, port)
	if e != nil {
		return v, e
	}
	// Single mode processes packets in order. A separate flow marks the end
	// of all alerts (including alerts emitted after the fileinfo record).
	marker := Download{Client: netip.MustParseAddr("192.0.2.1"), Server: netip.MustParseAddr("192.0.2.2"), Host: "marker.invalid", Data: []byte("GFW scan boundary")}
	end, e := downloadCapture(marker, markerPort)
	if e != nil {
		return v, e
	}
	deadline, _ := ctx.Deadline()
	if e = w.read.SetReadDeadline(deadline); e != nil {
		return v, e
	}
	if e = w.write.SetWriteDeadline(deadline); e != nil {
		return v, e
	}
	stop := context.AfterFunc(ctx, func() { w.read.Close(); w.write.Close() })
	defer stop()
	// Drain EVE concurrently. A noisy rule can fill the report pipe before
	// the worker finishes reading a large response.
	sent := make(chan error, 1)
	go func() {
		_, err := w.write.Write(data)
		if err == nil {
			_, err = w.write.Write(end)
		}
		if err != nil {
			w.read.Close()
		}
		sent <- err
	}()
	want := fmt.Sprintf("%x", sha256.Sum256(d.Data))
	boundary := fmt.Sprintf("%x", sha256.Sum256(marker.Data))
	complete := false
	remaining := 16 << 20
	for w.input.Scan() {
		line := w.input.Bytes()
		remaining -= len(line)
		if remaining < 0 {
			return v, errors.New("слишком большой отчёт Suricata")
		}
		var ev struct {
			Event string   `json:"event_type"`
			Src   uint16   `json:"src_port"`
			Dst   uint16   `json:"dest_port"`
			File  fileInfo `json:"fileinfo"`
			Alert struct {
				SID int64 `json:"signature_id"`
			}
		}
		if e = json.Unmarshal(line, &ev); e != nil {
			return v, e
		}
		src := ev.Src
		if src == 80 {
			src = ev.Dst
		}
		closed := ev.Event == "fileinfo" && ev.File.State == "CLOSED" && !ev.File.Gaps
		switch src {
		case markerPort:
			if closed && ev.File.SHA256 == boundary {
				if e = <-sent; e != nil {
					return v, e
				}
				if complete {
					return v, ctx.Err()
				}
				return v, errors.New("Suricata не подтвердила полный хеш загрузки")
			}
		case port:
			if closed && ev.File.SHA256 == want {
				complete = true
			}
			if ev.Event == "alert" {
				id := ev.Alert.SID
				if d.IOC && id >= 3980001 && id <= 3980003 {
					v.IOC = true
				} else {
					v.Signature = true
				}
				if len(v.SIDs) < 32 {
					v.SIDs = append(v.SIDs, id)
				}
			}
		default:
			return v, errors.New("неожиданный поток Suricata")
		}
	}
	if e = w.input.Err(); e != nil {
		return v, e
	}
	return v, errors.New("нет полного отчёта Suricata")
}

package ids

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
func downloadCapture(d Download) ([]byte, error) {
	var buf bytes.Buffer
	writer := pcapgo.NewWriter(&buf)
	if e := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); e != nil {
		return nil, e
	}
	src, dst := d.Client.AsSlice(), d.Server.AsSlice()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	seq := [2]uint32{300, 700}
	ports := [2]layers.TCPPort{50000, 80}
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

func (r *Runtime) ScanDownload(ctx context.Context, c Config, d Download) (Verdict, error) {
	var v Verdict
	if !c.Enabled || !d.Client.IsValid() || d.Client.BitLen() != d.Server.BitLen() || !simpleHost.MatchString(d.Host) || len(d.Data) == 0 || len(d.Data) > MaxDownload || (!d.IOC && !d.Signatures) {
		return v, errors.New("неверный запрос проверки загрузки")
	}
	if d.IOC {
		if c.FileIOC.Count() == 0 {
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
	dir, e := r.stageOutput(c, true)
	if e != nil {
		return v, e
	}
	defer os.RemoveAll(dir)
	// Stage creates private rules owned by root, readable by the sensor group.
	yaml, _, _ := strings.Cut(render(c, dir), "\noutputs:\n")
	yaml = strings.Replace(yaml, "depth: 1mb", "depth: 2mb", 1)
	yaml += `
app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          response-body-limit: 2mb
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            payload: no
            packet: no
            metadata: no
        - files:
            force-magic: no
            force-hash: [sha256]
`
	if e = os.WriteFile(filepath.Join(dir, "suricata.yaml"), []byte(yaml), 0640); e != nil {
		return v, e
	}
	data, e := downloadCapture(d)
	if e != nil {
		return v, e
	}
	path := filepath.Join(dir, "download.pcap")
	if e = os.WriteFile(path, data, 0640); e != nil {
		return v, e
	}
	if e = os.Chown(path, 0, int(r.gid)); e != nil {
		return v, e
	}
	if e = os.Chmod(path, 0640); e != nil {
		return v, e
	}
	// Hold the original descriptor throughout the scan. Only the sensor
	// group can append output, including with the service umask of 0077.
	f, e := os.OpenFile(filepath.Join(dir, "output", "eve.json"), os.O_CREATE|os.O_EXCL|os.O_RDONLY|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return v, e
	}
	defer f.Close()
	if e = f.Chown(0, int(r.gid)); e != nil {
		return v, e
	}
	if e = f.Chmod(0620); e != nil {
		return v, e
	}
	cmd := r.command(ctx, dir, c, false)
	cmd.Args = append(cmd.Args[:len(cmd.Args)-1], "-l", filepath.Join(dir, "output"), "-r", path, "--runmode", "single")
	log := newSensorLog()
	cmd.Stderr = log
	cmd.Stdout = log
	if e = cmd.Run(); e != nil {
		return v, fmt.Errorf("Suricata не завершила проверку: %w", e)
	}
	if st, e := f.Stat(); e != nil || !st.Mode().IsRegular() || st.Size() > 16<<20 {
		return v, errors.New("недопустимый отчёт Suricata")
	}
	complete := false
	want := fmt.Sprintf("%x", sha256.Sum256(d.Data))
	s := bufio.NewScanner(f)
	for s.Scan() {
		var ev struct {
			Event string   `json:"event_type"`
			File  fileInfo `json:"fileinfo"`
			Alert struct {
				SID int64 `json:"signature_id"`
			}
		}
		if e = json.Unmarshal(s.Bytes(), &ev); e != nil {
			return v, e
		}
		if ev.Event == "fileinfo" && ev.File.State == "CLOSED" && !ev.File.Gaps && ev.File.SHA256 == want {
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
	}
	if s.Err() != nil || !complete {
		return v, errors.New("Suricata не подтвердила полный хеш загрузки")
	}
	return v, nil
}

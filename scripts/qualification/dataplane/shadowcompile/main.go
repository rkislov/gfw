// Command shadowcompile emits a complete policy or diagnostic index on stdout.
package main

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/rkislov/gfw/internal/shadowips"
)

func run(args []string, src io.Reader, dst io.Writer) error {
	if len(args) == 1 && args[0] == "--coverage" {
		report, err := shadowips.Inventory(src)
		if err != nil {
			return err
		}
		return json.NewEncoder(dst).Encode(report)
	}
	var image []byte
	var err error
	switch {
	case len(args) == 4 && args[0] == "--feed-shadow-8":
		home, e := netip.ParsePrefix(args[1])
		if e != nil {
			return e
		}
		images, e := shadowips.BindFeed(src, home, args[2], args[3])
		if e != nil {
			return e
		}
		tw := tar.NewWriter(dst)
		for _, key := range []string{"dns.bin", "tls.bin", "host.bin", "uri.bin"} {
			b := images[key]
			if e = tw.WriteHeader(&tar.Header{Name: "policy-" + strings.TrimSuffix(key, ".bin"), Size: int64(len(b)), Mode: 0600}); e != nil {
				return e
			}
			if _, e = tw.Write(b); e != nil {
				return e
			}
		}
		return tw.Close()
	case len(args) == 2 && (args[0] == "--dns-shadow" || args[0] == "--tls-shadow" || args[0] == "--http-shadow-7" || args[0] == "--http-shadow-8" || args[0] == "--uri-shadow-8"):
		var report any
		var prefix netip.Prefix
		if prefix, err = netip.ParsePrefix(args[1]); err == nil {
			switch args[0] {
			case "--uri-shadow-8":
				image, report, err = shadowips.URICandidates(src, prefix)
			case "--http-shadow-7":
				image, report, err = shadowips.HTTPCandidates(src, prefix, 7)
			case "--http-shadow-8":
				image, report, err = shadowips.HTTPCandidates(src, prefix, 8)
			case "--tls-shadow":
				image, report, err = shadowips.TLSCandidates(src, prefix)
			default:
				image, report, err = shadowips.DNSCandidates(src, prefix)
			}
			if err == nil {
				err = json.NewEncoder(os.Stderr).Encode(report)
			}
		}
	case len(args) == 1 && args[0] == "--expressions":
		var expressions []shadowips.Expression
		d := json.NewDecoder(src)
		d.DisallowUnknownFields()
		if err = d.Decode(&expressions); err == nil {
			if d.Decode(new(any)) != io.EOF {
				return errors.New("trailing expression input")
			}
			image, err = shadowips.CompileExpressions(expressions)
		}
	case len(args) == 1 && args[0] == "--ioc":
		var indicators shadowips.Indicators
		d := json.NewDecoder(src)
		d.DisallowUnknownFields()
		if err = d.Decode(&indicators); err == nil {
			if d.Decode(new(any)) != io.EOF {
				return errors.New("trailing IOC input")
			}
			image, err = shadowips.CompileIOC(indicators)
		}
	case len(args) == 0:
		image, err = shadowips.Compile(src)
	default:
		return errors.New("usage: shadowcompile [--coverage | --dns-shadow HOME_CIDR | --tls-shadow HOME_CIDR | --http-shadow-{7,8} HOME_CIDR | --uri-shadow-8 HOME_CIDR | --feed-shadow-8 HOME_CIDR LOCAL_POLICY_SHA256 ZIP_SHA256 | --ioc | --expressions]")
	}
	if err != nil {
		return err
	}
	n, err := dst.Write(image)
	if err == nil && n != len(image) {
		return io.ErrShortWrite
	}
	return err
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "shadowcompile:", err)
		os.Exit(1)
	}
}

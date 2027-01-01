// Command shadowcompile emits a complete policy or diagnostic index on stdout.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/ids"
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
	case len(args) == 1 && args[0] == "--pin-et-open":
		var raw []byte
		raw, err = io.ReadAll(io.LimitReader(src, ids.MaxArchive+1))
		if err != nil {
			return err
		}
		cat, e := ids.ParseET("et-open", raw)
		if e != nil {
			return e
		}
		actions := make(map[string]string)
		for category := range cat.Counts {
			actions[category] = "alert"
		}
		sub, e := cat.Pin(actions)
		if e != nil {
			return e
		}
		image = sub.Packed
	case len(args) == 4 && args[0] == "--feed-shadow-8",
		len(args) == 5 && (args[0] == "--feed-merge-8" || args[0] == "--feed-fetch-8"):
		return compileFeed(args, src, dst, feed.NewClient().VPPSnapshot)
	case len(args) == 2 && (args[0] == "--dns-shadow" || args[0] == "--tls-shadow" || args[0] == "--http-shadow-7" || args[0] == "--http-shadow-8" || args[0] == "--uri-shadow-8" || args[0] == "--web-shadow-8" || args[0] == "--flow-shadow-8"):
		var report any
		var prefix netip.Prefix
		if prefix, err = netip.ParsePrefix(args[1]); err == nil {
			switch args[0] {
			case "--flow-shadow-8":
				image, report, err = shadowips.FlowCandidates(src, prefix)
			case "--web-shadow-8":
				image, report, err = shadowips.WebCandidates(src, prefix)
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
		return errors.New("usage: shadowcompile [--coverage | --dns-shadow HOME_CIDR | --tls-shadow HOME_CIDR | --http-shadow-{7,8} HOME_CIDR | --uri-shadow-8 HOME_CIDR | --web-shadow-8 HOME_CIDR | --flow-shadow-8 HOME_CIDR | --feed-shadow-8 HOME_CIDR LOCAL_POLICY_SHA256 ZIP_SHA256 | --pin-et-open | --feed-merge-8 HOME_CIDR PINNED_GZIP LOCAL_RULES ZIP_SHA256 | --feed-fetch-8 HOME_CIDR PINNED_GZIP LOCAL_RULES ET_SOURCE_SHA256 | --ioc | --expressions]")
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

func compileFeed(args []string, src io.Reader, dst io.Writer, fetch func(context.Context, string, string) (feed.Entry, error)) error {
	home, e := netip.ParsePrefix(args[1])
	if e != nil {
		return e
	}
	if !home.Addr().Is4() || home != home.Masked() || home.Bits() == 0 {
		return errors.New("explicit IPv4 home network required")
	}
	var images map[string][]byte
	if args[0] != "--feed-shadow-8" {
		policy, err := os.Open(args[2])
		if err != nil {
			return err
		}
		defer policy.Close()
		dec, err := gzip.NewReader(policy)
		if err != nil {
			return err
		}
		defer dec.Close()
		local, err := os.Open(args[3])
		if err != nil {
			return err
		}
		defer local.Close()
		digest := args[4]
		if args[0] == "--feed-fetch-8" {
			// Read the subscription key from a pipe, never from argv.
			secret, err := io.ReadAll(io.LimitReader(src, 4097))
			if err != nil || len(secret) > 4096 {
				return errors.New("invalid subscription input")
			}
			candidate, err := fetch(context.Background(), strings.TrimSpace(string(secret)), args[4])
			if err != nil {
				return err
			}
			src = bytes.NewReader(candidate.Raw)
			digest = candidate.SHA256
		}
		var report shadowips.FeedCoverage
		images, report, e = shadowips.MergeFeed(src, dec, local, home, digest)
		if e == nil {
			enc := json.NewEncoder(os.Stderr)
			for _, v := range []any{report.DNS, report.TLS, report.Host, report.URI} {
				if err := enc.Encode(v); err != nil {
					return err
				}
			}
			fmt.Fprintf(os.Stderr, "GFW Feed zip=%s base=%s local=%s active=%d added=%d indexed=%d\n", digest, report.BaseSHA, report.LocalSHA, report.Base, report.Local, report.Indexed)
		}
	} else {
		images, e = shadowips.BindFeed(src, home, args[2], args[3])
	}
	if e != nil {
		return e
	}
	tw := tar.NewWriter(dst)
	for _, key := range []string{"dns.bin", "tls.bin", "host.bin", "uri.bin"} {
		b := images[key]
		if args[0] != "--feed-shadow-8" {
			fmt.Fprintf(os.Stderr, "GFW Feed image %s %x\n", strings.TrimSuffix(key, ".bin"), sha256.Sum256(b))
		}
		if e = tw.WriteHeader(&tar.Header{Name: "policy-" + strings.TrimSuffix(key, ".bin"), Size: int64(len(b)), Mode: 0600}); e != nil {
			return e
		}
		if _, e = tw.Write(b); e != nil {
			return e
		}
	}
	return tw.Close()

}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "shadowcompile:", err)
		os.Exit(1)
	}
}

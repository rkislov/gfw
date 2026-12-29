package ids

import (
	"database/sql"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// EVE does not share the NFQUEUE serial. Look for alerts in the retained
// journal, binding both endpoints to their own ports even for replies.
type PacketQuery struct {
	At           int64
	Src, Dst     string
	Sport, Dport uint16
	Proto        string
}

func ParsePacketQuery(q url.Values) (PacketQuery, error) {
	at, e := strconv.ParseInt(q.Get("at_ms"), 10, 64)
	src, a := netip.ParseAddr(q.Get("src"))
	dst, b := netip.ParseAddr(q.Get("dst"))
	sp, c := strconv.ParseUint(q.Get("sport"), 10, 16)
	dp, d := strconv.ParseUint(q.Get("dport"), 10, 16)
	proto := strings.ToUpper(q.Get("proto"))
	if e != nil || at < 2000 || at > 253402300797999 || a != nil || b != nil || src.Zone() != "" || dst.Zone() != "" || src.Is4() != dst.Is4() || c != nil || d != nil || proto != "TCP" && proto != "UDP" || len(q) != 6 {
		return PacketQuery{}, errors.New("Некорректные параметры пакета")
	}
	for _, v := range q {
		if len(v) != 1 {
			return PacketQuery{}, errors.New("Повтор параметра пакета")
		}
	}
	return PacketQuery{at, src.String(), dst.String(), uint16(sp), uint16(dp), proto}, nil
}

func packetAlerts(db *sql.DB, p PacketQuery) ([]Alert, error) {
	// At is UTC RFC3339Nano. Normalize its optional fractional part before
	// comparing or limiting results. A newer unrelated flood cannot hide a hit.
	const filter = ` WHERE upper(proto)=? AND
 ((src=? AND dst=? AND src_port=? AND dst_port=?) OR
 (src=? AND dst=? AND src_port=? AND dst_port=?)) AND
 (substr(at,1,19)||'.'||substr(rtrim(substr(at,21),'Z')||'000',1,3)) BETWEEN ? AND ?
 ORDER BY id DESC LIMIT 100`
	stamp := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000") }
	return queryEvents(db, filter, p.Proto, p.Src, p.Dst, p.Sport, p.Dport, p.Dst, p.Src, p.Dport, p.Sport, stamp(p.At-2000), stamp(p.At+2000))
}

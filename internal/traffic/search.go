package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	pageRows    = 100
	journalTail = 5 * time.Second
)

// Search keeps the legacy array with the extra row used by existing clients.
func (c *ClickHouse) Search(ctx context.Context, input url.Values) ([]Event, error) {
	p, err := c.SearchPage(ctx, input)
	return p.Events, err
}

type JournalPage struct {
	Events      []Event `json:"events"`
	StartCursor string  `json:"start_cursor,omitempty"`
	NextCursor  string  `json:"next_cursor,omitempty"`
}

// The cursor is an untrusted seek key, never SQL or an authorization token.
// The filter fingerprint catches accidental reuse after a change of filters.
type journalCursor struct {
	Anchor int64
	At     int64
	ID     string
	Page   int
	Filter string
}

func (k journalCursor) encode(edge Event, page int) string {
	k.At, k.ID, k.Page = edge.At, edge.EventID, page
	b, _ := json.Marshal(k)
	return base64.RawURLEncoding.EncodeToString(b)
}

var errCursor = errors.New("Условия поиска или позиция в журнале изменились. Обновите первую страницу")

func pageKey(input url.Values, page int, now, window int64) (journalCursor, error) {
	filters := url.Values{}
	for name, values := range input {
		if name != "cursor" && name != "page" && name != "pagination" {
			filters[name] = values
		}
	}
	digest := sha256.Sum256([]byte(filters.Encode()))
	filter := base64.RawURLEncoding.EncodeToString(digest[:])
	if !input.Has("cursor") && page == 1 {
		return journalCursor{Anchor: now, Filter: filter}, nil
	}
	raw := input.Get("cursor")
	if len(raw) == 0 || len(raw) > 1024 || len(input["cursor"]) != 1 {
		return journalCursor{}, errCursor
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	var k journalCursor
	if err != nil || json.Unmarshal(data, &k) != nil || k.Filter != filter || k.Page != page ||
		k.Anchor <= 0 || k.Anchor > now || k.At < k.Anchor-window ||
		len(k.ID) == 0 || len(k.ID) > 256 || strings.ContainsAny(k.ID, "\x00\r\n\t") {
		return journalCursor{}, errCursor
	}
	return k, nil
}

func (c *ClickHouse) SearchPage(ctx context.Context, input url.Values) (JournalPage, error) {
	page := 1
	if raw := input.Get("page"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return JournalPage{}, errors.New("Номер страницы должен быть от 1 до 10000")
		}
		page = parsed
	}
	if page < 1 || page > 10000 {
		return JournalPage{}, errors.New("Номер страницы должен быть от 1 до 10000")
	}
	hours, err := strconv.Atoi(input.Get("hours"))
	if err != nil || hours < 1 || hours > 2160 {
		return JournalPage{}, errors.New("Диапазон поиска должен быть от 1 до 2160 часов")
	}

	cursorMode := input.Get("pagination") == "cursor"
	if !cursorMode && (input.Get("pagination") != "" || input.Has("cursor")) {
		return JournalPage{}, errCursor
	}
	now := time.Now().UnixMilli()
	window := int64(hours) * time.Hour.Milliseconds()
	key := journalCursor{Anchor: now}
	if cursorMode {
		key, err = pageKey(input, page, now, window)
		if err != nil {
			return JournalPage{}, err
		}
	}
	since := key.Anchor - window
	params := url.Values{"param_since": {strconv.FormatInt(since, 10)}, "max_execution_time": {"5"}, "max_threads": {"2"}}
	filters, err := searchFilters(input, params)
	if err != nil {
		return JournalPage{}, err
	}
	// FINAL must resolve retries before inspecting non-key columns. Only
	// the (at_ms,event_id) sorting key is safe to push into PREWHERE.
	query := "SELECT * FROM " + table + " FINAL PREWHERE at_ms >= {since:Int64}"
	upper := key.Anchor
	if key.ID != "" {
		op := "<"
		if page == 1 {
			op = "<=" // Going back restores the original first row.
		}
		// An explicit bound on the leading key lets ClickHouse prune
		// newer granules even when it cannot infer it from the tuple.
		query += " AND at_ms <= {edge:Int64} AND (at_ms,event_id) " + op + " ({edge:Int64},{id:String})"
		params.Set("param_edge", strconv.FormatInt(key.At, 10))
		params.Set("param_id", key.ID)
		upper = key.At
	}
	where := strings.Join(filters, " AND ")
	if where != "" {
		query += " WHERE " + where
	}
	query += " ORDER BY at_ms DESC,event_id DESC LIMIT " + strconv.Itoa(pageRows+1)
	if !cursorMode && page > 1 {
		query += " OFFSET " + strconv.Itoa((page-1)*pageRows)
	}
	query += " FORMAT JSONEachRow"
	// Most interactive pages come from the newest few seconds. Limit FINAL
	// to that slice first. For sparse results retry the *whole* original range
	// in one query, never concatenate two reads from different snapshots.
	// Correlated packet diagnostics already perform global uniqueness checks.
	var events []Event
	if tail := upper - journalTail.Milliseconds(); cursorMode && tail > since && !strings.Contains(where, "{since:Int64}") {
		params.Set("param_since", strconv.FormatInt(tail, 10))
		events, err = c.readEvents(ctx, query, params, input)
		if err != nil {
			return JournalPage{}, err
		}
		params.Set("param_since", strconv.FormatInt(since, 10))
	}
	if len(events) < pageRows+1 {
		events, err = c.readEvents(ctx, query, params, input)
		if err != nil {
			return JournalPage{}, err
		}
	}
	out := JournalPage{Events: events}
	if cursorMode && len(events) > 0 {
		if page == 1 {
			out.StartCursor = key.encode(events[0], 1)
		}
		if len(events) > pageRows {
			out.Events = events[:pageRows]
			if page < 10000 {
				out.NextCursor = key.encode(events[pageRows-1], page+1)
			}
		}
	}
	return out, nil
}

func (c *ClickHouse) readEvents(ctx context.Context, query string, params, input url.Values) ([]Event, error) {
	raw, err := c.request(ctx, query, nil, params)
	if err != nil {
		return nil, err
	}
	out := make([]Event, 0, pageRows+1)
	packetID := params.Get("param_packet_id")
	if packetID == "" && len(input["filter"]) == 1 {
		if strings.HasPrefix(input.Get("filter"), "packet_id:eq:") {
			packetID = params.Get("param_f0")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var e Event
		err = dec.Decode(&e)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("ClickHouse вернул некорректные события")
		}
		e.unpackFlow()
		if e.Kind == "packet" {
			e.PacketID = e.EventID
		} else if e.Kind == "vpp" {
			e.PacketCandidate = packetID
		} else {
			e.PacketID = packetID
		}
		out = append(out, e)
	}
	return out, nil
}

package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ClickHouse/ch-go/chpool"
)

type Destination struct {
	NativePort string `json:"native_port,omitempty"`
	URL        string `json:"url"`
	Database   string `json:"database"`
	User       string `json:"user"`
	Password   string `json:"password,omitempty"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)

func (d Destination) Validate() error {
	if d.URL == "" {
		return nil
	}
	if d.NativePort != "" {
		port, err := strconv.ParseUint(d.NativePort, 10, 16)
		if err != nil || port == 0 || strconv.FormatUint(port, 10) != d.NativePort {
			return errors.New("Порт ClickHouse Native должен быть от 1 до 65535")
		}
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return errors.New("Укажите адрес ClickHouse без пути, параметров и учётных данных")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return errors.New("Для ClickHouse нужен HTTPS или HTTP на loopback")
	}
	if !identifier.MatchString(d.Database) || len(d.User) > 128 || len(d.Password) > 1024 {
		return errors.New("Некорректное имя базы или учётные данные")
	}
	return nil
}

type ClickHouse struct {
	native      *chpool.Pool
	nativeErr   error
	receipt     atomic.Pointer[Receipt]
	parallel    parallelWriter
	destination Destination
	client      *http.Client
}

func Connect(d Destination) *ClickHouse {
	c := &ClickHouse{destination: d, client: &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if d.NativePort != "" {
		c.initNative()
	}
	return c
}

const table = "gfw_traffic_v1"

const ddl = `CREATE TABLE IF NOT EXISTS gfw_traffic_v1 (
	event_id String, device String, boot String, namespace String, at_ms Int64,
	kind LowCardinality(String), flow_id String, zone UInt16, src String, dst String,
	sport UInt16, dport UInt16, reply_src String, reply_dst String, reply_sport UInt16, reply_dport UInt16,
	proto UInt8, nat Bool, bytes Nullable(UInt64), packets Nullable(UInt64),
	reply_bytes Nullable(UInt64), reply_packets Nullable(UInt64), rule String, revision Int64,
	action LowCardinality(String), direction LowCardinality(String), in_ifindex UInt32, out_ifindex UInt32
) ENGINE=ReplacingMergeTree
PARTITION BY toYYYYMM(toDateTime(intDiv(at_ms,1000)))
ORDER BY (at_ms,event_id)
TTL toDateTime(intDiv(at_ms,1000)) + toIntervalDay(if(kind='rule',90,30))
SETTINGS non_replicated_deduplication_window=1024`

func (c *ClickHouse) request(ctx context.Context, query string, data io.Reader, params url.Values) ([]byte, error) {
	return c.requestLimited(ctx, query, data, params, 2<<20)
}
func (c *ClickHouse) requestLimited(ctx context.Context, query string, data io.Reader, params url.Values, limit int64) ([]byte, error) {
	return c.post(ctx, query, data, params, limit, "application/octet-stream")
}

func (c *ClickHouse) post(ctx context.Context, query string, data io.Reader, params url.Values, limit int64, contentType string) ([]byte, error) {
	return c.postSized(ctx, query, data, params, limit, contentType, 0)
}

func (c *ClickHouse) postSized(ctx context.Context, query string, data io.Reader, params url.Values, limit int64, contentType string, reserve int) ([]byte, error) {
	if params == nil {
		params = url.Values{}
	}
	params.Set("database", c.destination.Database)
	params.Set("query", query)
	params.Set("wait_end_of_query", "1")
	params.Set("output_format_json_quote_64bit_integers", "0")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.destination.URL, "/")+"/?"+params.Encode(), data)
	if err != nil {
		return nil, errors.New("Некорректный адрес ClickHouse")
	}
	if c.destination.User != "" || c.destination.Password != "" {
		req.SetBasicAuth(c.destination.User, c.destination.Password)
	}
	req.Header.Set("Content-Type", contentType)
	if reserve > 0 {
		req.Header.Set("Accept-Encoding", "identity")
	}
	response, err := c.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("Истекло время ожидания ответа ClickHouse")
		}
		return nil, errors.New("Не удалось подключиться к ClickHouse")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		if code, err := strconv.Atoi(response.Header.Get("X-ClickHouse-Exception-Code")); err == nil && code > 0 {
			return nil, fmt.Errorf("ClickHouse вернул HTTP %d (код %d)", response.StatusCode, code)
		}
		return nil, fmt.Errorf("ClickHouse вернул HTTP %d", response.StatusCode)
	}
	var body []byte
	if reserve > 0 && int64(reserve) <= limit {
		buf := bytes.NewBuffer(make([]byte, 0, reserve+bytes.MinRead))
		_, err = buf.ReadFrom(io.LimitReader(response.Body, limit+1))
		body = buf.Bytes()
	} else {
		body, err = io.ReadAll(io.LimitReader(response.Body, limit+1))
	}
	if err != nil || int64(len(body)) > limit {
		return nil, errors.New("Ответ ClickHouse неполный или слишком большой")
	}
	return body, nil
}

func (c *ClickHouse) Init(ctx context.Context) error {
	return c.execute(ctx, ddl, nil)
}

func (c *ClickHouse) execute(ctx context.Context, query string, data io.Reader) error {
	body, err := c.request(ctx, query, data, nil)
	if err == nil && len(bytes.TrimSpace(body)) != 0 {
		return errors.New("ClickHouse не подтвердил выполнение запроса")
	}
	return err
}

func (c *ClickHouse) Insert(ctx context.Context, batch Batch) error {
	// Legacy agents send JSON to the panel. Keep the ClickHouse wire
	// protocol identical to the native bulk path.
	if len(batch.Events) == 0 {
		return nil
	}
	body := make([]byte, 0, min(len(batch.Events), BatchSize)*256)
	for i := range batch.Events {
		body = appendRow(body, &batch.Events[i])
	}
	return c.InsertParallel(ctx, Bulk{Body: body, Count: len(batch.Events)})
}

func (c *ClickHouse) Search(ctx context.Context, input url.Values) ([]Event, error) {
	page := 1
	if raw := input.Get("page"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return nil, errors.New("Номер страницы должен быть от 1 до 10000")
		}
		page = parsed
	}
	if page < 1 || page > 10000 {
		return nil, errors.New("Номер страницы должен быть от 1 до 10000")
	}
	hours, err := strconv.Atoi(input.Get("hours"))
	if err != nil || hours < 1 || hours > 2160 {
		return nil, errors.New("Диапазон поиска должен быть от 1 до 2160 часов")
	}
	cutoff := time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli()
	conditions := []string{"at_ms >= {since:Int64}"}
	params := url.Values{"param_since": {strconv.FormatInt(cutoff, 10)}, "max_execution_time": {"5"}}
	filters, err := searchFilters(input, params)
	if err != nil {
		return nil, err
	}
	conditions = append(conditions, filters...)
	query := "SELECT * FROM " + table + " FINAL WHERE " + strings.Join(conditions, " AND ") + " ORDER BY at_ms DESC,event_id DESC LIMIT 101 OFFSET " + strconv.Itoa((page-1)*100) + " FORMAT JSONEachRow"
	raw, err := c.request(ctx, query, nil, params)
	if err != nil {
		return nil, err
	}
	out := []Event{}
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

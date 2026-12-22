package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
)

type Retention struct {
	FlowDays int `json:"flow_days"`
	RuleDays int `json:"rule_days"`
}
type Disk struct {
	Total   uint64 `json:"total_space"`
	Free    uint64 `json:"free_space"`
	Reserve uint64 `json:"keep_free_space"`
}
type Storage struct {
	Rows      uint64     `json:"total_rows"`
	Bytes     uint64     `json:"total_bytes"`
	Retention *Retention `json:"retention,omitempty"`
	Disk      *Disk      `json:"disk,omitempty"`
}
type Activity struct {
	Field  string `json:"field"`
	Value  string `json:"value"`
	Events uint64 `json:"events"`
}

var ttlPattern = regexp.MustCompile("(?i)TTL\\s+toDateTime\\(intDiv\\(at_ms,\\s*1000\\)\\)\\s*\\+\\s*toIntervalDay\\(if\\(kind\\s*=\\s*'rule',\\s*([0-9]+),\\s*([0-9]+)\\)\\)")

func parseRetention(ddl string) *Retention {
	m := ttlPattern.FindStringSubmatch(ddl)
	if m == nil {
		return nil
	}
	rule, _ := strconv.Atoi(m[1])
	flow, _ := strconv.Atoi(m[2])
	return &Retention{FlowDays: flow, RuleDays: rule}
}

func (c *ClickHouse) Storage(ctx context.Context) (Storage, error) {
	var s Storage
	var meta struct {
		Storage
		DDL string `json:"create_table_query"`
	}
	b, err := c.request(ctx, "SELECT total_bytes,total_rows,create_table_query FROM system.tables WHERE database=currentDatabase() AND name='"+table+"' FORMAT JSONEachRow", nil, nil)
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(b, &meta); err != nil {
		return s, errors.New("Метаданные журнала недоступны")
	}
	s = meta.Storage
	s.Retention = parseRetention(meta.DDL)
	// A remote installation can withhold disk statistics without disabling delivery.
	b, err = c.request(ctx, "SELECT total_space,free_space,keep_free_space FROM system.disks WHERE name='default' FORMAT JSONEachRow", nil, nil)
	var disk Disk
	if err == nil && json.Unmarshal(b, &disk) == nil && disk.Total > 0 {
		s.Disk = &disk
	}
	return s, nil
}

func (c *ClickHouse) SetRetention(ctx context.Context, r Retention) error {
	if r.FlowDays < 1 || r.FlowDays > 365 || r.RuleDays < 1 || r.RuleDays > 365 {
		return errors.New("Срок хранения должен быть от 1 до 365 дней")
	}
	s, err := c.Storage(ctx)
	if err != nil {
		return err
	}
	if s.Retention == nil {
		return errors.New("У таблицы нестандартная политика хранения")
	}
	if *s.Retention == r {
		return nil
	}
	// New parts get the new TTL immediately. Avoid rewriting the full history on a busy gateway.
	q := fmt.Sprintf("ALTER TABLE "+table+" MODIFY TTL toDateTime(intDiv(at_ms,1000)) + toIntervalDay(if(kind='rule',%d,%d))", r.RuleDays, r.FlowDays)
	b, err := c.request(ctx, q, nil, url.Values{"materialize_ttl_after_modify": {"0"}})
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) != 0 {
		return errors.New("ClickHouse не подтвердил изменение срока хранения")
	}
	return nil
}

// Counts are events, not accumulated byte counters from repeated conntrack snapshots.
func (c *ClickHouse) Activity(ctx context.Context) ([]Activity, error) {
	q := "SELECT item.1 AS field,item.2 AS value,count() AS events FROM " + table + " FINAL ARRAY JOIN [('src',src),('proto',toString(proto))] AS item WHERE at_ms >= toUnixTimestamp64Milli(now64(3))-900000 AND item.2 != '' GROUP BY field,value ORDER BY field,events DESC,value LIMIT 5 BY field FORMAT JSONEachRow"
	b, err := c.request(ctx, q, nil, url.Values{"max_execution_time": {"4"}, "max_threads": {"2"}})
	if err != nil {
		return nil, err
	}
	out := []Activity{}
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var row Activity
		if json.Unmarshal(line, &row) != nil {
			return nil, errors.New("Не удалось прочитать статистику")
		}
		out = append(out, row)
	}
	return out, nil
}

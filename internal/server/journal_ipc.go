package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// Use one connection pool per agent socket. Only the traffic batch reader
// and its ACKs share this pool. Keep the existing JSON control API and
// legacy fallback. Never dial the URL host, follow redirects, or negotiate
// compression for local RowBinary data.
func (s *Server) journalClient() *http.Client {
	m := s.traffic
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.journalHTTP != nil {
			return m.journalHTTP
		}
	}
	socket := s.AgentSocket
	client := &http.Client{
		Timeout:       90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
			DisableCompression: true, MaxIdleConnsPerHost: 6, IdleConnTimeout: 15 * time.Second,
			DisableKeepAlives: m == nil,
		},
	}
	if m != nil {
		m.journalHTTP = client
	}
	return client
}

func (s *Server) journalACK(ctx context.Context, path string, proof any) error {
	body, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://agent"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.journalClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Consume the whole bounded ACK to make the socket reusable. A short
	// read, non-200, trailing garbage or missing OK is never a success.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil {
		return err
	}
	var result struct {
		OK bool `json:"ok"`
	}
	if resp.StatusCode != http.StatusOK || len(data) > 8192 || json.Unmarshal(data, &result) != nil || !result.OK {
		return errors.New(ackError)
	}
	return nil
}

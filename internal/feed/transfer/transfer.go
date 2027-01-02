package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// A feed can change between requests. Never splice a prefix of one edition
// onto another one. Keep completed projections and retry just the failed GET.
func Fetch(ctx context.Context, client *http.Client, req *http.Request, limit int64) ([]byte, http.Header, error) {
	return fetchWithRetry(ctx, client, req, limit, time.Minute, time.Second)
}

type HTTPError int

func (e HTTPError) Error() string { return fmt.Sprintf("сервер вернул HTTP %d", e) }

var errIdle = errors.New("сервер перестал передавать данные")

func fetchWithRetry(ctx context.Context, client *http.Client, req *http.Request, limit int64, idle, backoff time.Duration) ([]byte, http.Header, error) {
	for retry := 0; ; retry++ {
		data, h, again, err := readAttempt(ctx, client, req, limit, idle)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !again || retry >= 2 {
			return data, h, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(backoff << retry):
		}
	}
}

// Never return transport errors. ET Pro URLs contain the subscription key.
func readAttempt(parent context.Context, client *http.Client, req *http.Request, limit int64, idle time.Duration) ([]byte, http.Header, bool, error) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	timer := time.AfterFunc(idle, func() { cancel(errIdle) })
	defer timer.Stop()
	res, err := client.Do(req.Clone(ctx))
	if err != nil {
		if context.Cause(ctx) == errIdle {
			return nil, nil, true, errIdle
		}
		return nil, nil, true, errors.New("не удалось установить HTTPS-соединение")
	}
	defer res.Body.Close()
	if code := res.StatusCode; code != http.StatusOK {
		return nil, nil, code == 408 || code == 429 || code == 500 || code == 502 || code == 503 || code == 504, HTTPError(code)
	}
	tooLarge := fmt.Errorf("превышен лимит %d КиБ", limit>>10)
	if res.ContentLength > limit {
		return nil, nil, false, tooLarge
	}
	timer.Reset(idle)
	data, err := io.ReadAll(io.LimitReader(activeReader{res.Body, timer, idle}, limit+1))
	if int64(len(data)) > limit {
		return nil, nil, false, tooLarge
	}
	if context.Cause(ctx) == errIdle {
		return nil, nil, true, errIdle
	}
	if err != nil || res.ContentLength > 0 && int64(len(data)) != res.ContentLength {
		return nil, nil, true, errors.New("неполный ответ сервера")
	}
	return data, res.Header, false, nil
}

type activeReader struct {
	io.Reader
	timer *time.Timer
	idle  time.Duration
}

func (r activeReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if n > 0 {
		r.timer.Reset(r.idle)
	}
	return n, err
}

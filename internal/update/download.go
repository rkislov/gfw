package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

const (
	downloadBudget = 2 * time.Hour
	downloadIdle   = time.Minute
	maxRetries     = 5
)

// All attempts start from the release URL. Redirects to GitHub's temporary
// asset URLs are validated again and are never logged or saved.
func retry(ctx context.Context, attempts int, delay time.Duration, attempt func() (bool, error)) error {
	for n := 0; ; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		again, err := attempt()
		if !again || err == nil || n >= attempts {
			return err
		}
		wait := delay << n
		slog.Warn("GitHub download retry", "retry", n+1, "delay", wait, "reason", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func transient(status int) bool {
	return status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504
}

var byteRange = regexp.MustCompile(`^bytes ([0-9]{1,10})-([0-9]{1,10})/([0-9]{1,10})$`)

// An open-ended Range must cover exactly the remaining bytes.
func remaining(res *http.Response, offset int64) (int64, error) {
	m := byteRange.FindStringSubmatch(res.Header.Get("Content-Range"))
	if m != nil && offset > 0 {
		start, _ := strconv.ParseInt(m[1], 10, 64)
		end, _ := strconv.ParseInt(m[2], 10, 64)
		total, _ := strconv.ParseInt(m[3], 10, 64)
		if start == offset && start <= end && end+1 == total && total <= packageLimit && (res.ContentLength < 0 || res.ContentLength == total-start) {
			return total - start, nil
		}
	}
	return 0, errors.New("GitHub вернул некорректный диапазон пакета")
}

func (g github) transfer(ctx context.Context, c Candidate, f *os.File, idle time.Duration, attempt int) (bool, error) {
	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return false, err
	}
	status := progress{Name: c.Name, Bytes: offset, Retry: attempt}
	if g.report != nil {
		g.report(status)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset(c.Version, c.Name), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "GFW-Update")
	req.Header.Set("Accept-Encoding", "identity")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		slog.Info("Resuming GFW package", "package", c.Name, "offset", offset)
	}
	res, err := g.client.Do(req)
	if err != nil {
		return true, errors.New("соединение с GitHub прервано")
	}
	defer res.Body.Close()
	size := res.ContentLength
	switch res.StatusCode {
	case http.StatusPartialContent:
		size, err = remaining(res, offset)
		if err != nil {
			return false, err
		}
	case http.StatusOK:
		// A server ignoring Range sends the complete file, never append it.
		if offset > 0 {
			if err = f.Truncate(0); err != nil {
				return false, err
			}
			if _, err = f.Seek(0, io.SeekStart); err != nil {
				return false, err
			}
			offset = 0
		}
	case http.StatusRequestedRangeNotSatisfiable:
		if offset > 0 {
			if err = f.Truncate(0); err != nil {
				return false, err
			}
			return true, errors.New("диапазон недоступен, повторная загрузка с начала")
		}
		fallthrough
	default:
		return transient(res.StatusCode), fmt.Errorf("GitHub вернул HTTP %d", res.StatusCode)
	}
	if size > packageLimit-offset || (res.Header.Get("Content-Encoding") != "" && res.Header.Get("Content-Encoding") != "identity") {
		return false, errors.New("недопустимый размер или кодировка пакета")
	}
	timer.Reset(idle)
	if size > 0 {
		status.Total = offset + size
	}
	var last time.Time
	buf := make([]byte, 64<<10)
	var received int64
	for {
		n, readErr := res.Body.Read(buf)
		if n > 0 {
			timer.Reset(idle)
			received += int64(n)
			if received > packageLimit-offset || size > 0 && received > size {
				return false, errors.New("превышен размер пакета")
			}
			if _, err = f.Write(buf[:n]); err != nil {
				return false, err
			}
		}
		if g.report != nil && (time.Since(last) >= time.Second || readErr != nil) {
			status.Bytes = offset + received
			g.report(status)
			last = time.Now()
		}
		if readErr == nil {
			continue
		}
		if readErr != io.EOF || received == 0 || size > 0 && size != received {
			return true, fmt.Errorf("загрузка прервана после %d байт", offset+received)
		}
		return false, nil
	}
}

func partial(dir string, c Candidate) string { return filepath.Join(dir, ".download-"+c.SHA+".part") }

// The directory is private to the updater. Keep at most the two files
// identified by the signed manifests, including across service restarts.
func prune(dir string, prev, next Candidate) error {
	names, err := filepath.Glob(filepath.Join(dir, ".download-*.part"))
	if err != nil {
		return err
	}
	for _, name := range names {
		if name != partial(dir, prev) && name != partial(dir, next) {
			if err = os.Remove(name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g github) download(ctx context.Context, c Candidate, dir string) error {
	path := partial(dir, c)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	// A completed rollback package may already be cached after a broken connection.
	if st, e := f.Stat(); e != nil {
		return e
	} else if st.Size() > 0 && st.Size() <= packageLimit && verifyFile(path, c) == nil {
		return f.Sync()
	}
	attempt := -1
	err = retry(ctx, maxRetries, time.Second, func() (bool, error) {
		attempt++
		return g.transfer(ctx, c, f, downloadIdle, attempt)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", c.Name, err)
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = verifyFile(path, c); err != nil {
		if e := os.Remove(path); e != nil {
			return e
		}
		return errors.New("SHA-256 пакета не совпадает с подписанным списком")
	}
	return nil
}

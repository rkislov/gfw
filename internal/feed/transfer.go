package feed

import (
	"context"
	"net/http"

	"github.com/rkislov/gfw/internal/feed/transfer"
)

type HTTPError = transfer.HTTPError

func Fetch(ctx context.Context, client *http.Client, req *http.Request, limit int64) ([]byte, http.Header, error) {
	return transfer.Fetch(ctx, client, req, limit)
}

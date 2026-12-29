//go:build !linux

package agent

import "context"

func RunManagedAudit(ctx context.Context, dir, socket, path string) error {
	return RunAuditService(ctx, dir, socket)
}

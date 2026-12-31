//go:build !linux

package agent

import "context"

func (m *Manager) startServiceAudit() error { return m.ensureAudit() }

func RunManagedAudit(ctx context.Context, dir, socket, path string) error {
	return RunAuditService(ctx, dir, socket)
}

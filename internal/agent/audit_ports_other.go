//go:build !linux

package agent

func auditPorts(map[string]bool) []AuditPort { return nil }

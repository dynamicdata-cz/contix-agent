//go:build !windows

package agent

// DefaultStateDir is the agent state directory (keys, certificates, outbox).
const DefaultStateDir = "/var/lib/contix-agent-host"

func newPlatformCollector() *Collector { return &Collector{Exec: runProgram} }

// ServiceHint tells the administrator how to start the agent after enrollment.
const ServiceHint = "systemctl enable --now contix-agent"

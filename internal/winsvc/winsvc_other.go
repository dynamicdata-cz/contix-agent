//go:build !windows

// Package winsvc runs the agent as a Windows service; on other systems it is not available.
package winsvc

import (
	"context"
	"errors"
)

// Run is only available on Windows (systemd starts the agent with "agent run" elsewhere).
func Run(string, func(ctx context.Context) error) error {
	return errors.New("the service mode is only available on Windows – use \"agent run\"")
}

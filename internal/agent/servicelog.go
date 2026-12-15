package agent

import (
	"os"
	"path/filepath"
)

// serviceLogMax caps agent.log; a larger file is rotated to agent.log.1 when the service starts.
const serviceLogMax = 5 << 20

// OpenServiceLog opens <state-dir>/agent.log for the Windows service (no journal there).
func OpenServiceLog(p Paths) (*os.File, error) {
	path := filepath.Join(p.Dir, "agent.log")
	if st, err := os.Stat(path); err == nil && st.Size() > serviceLogMax {
		_ = os.Rename(path, path+".1")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

//go:build windows

package agent

import "os"

func fileGID(os.FileInfo) int { return -1 }

func fileUID(os.FileInfo) int { return -1 }

func fileBlocksBytes(os.FileInfo) int64 { return -1 }

func fsUsage(string) (int64, int64, int64, bool) { return 0, 0, 0, false }

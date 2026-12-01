//go:build linux

package cmd

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
)

func readLinuxMemTotalBytes() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil && kb > 0 {
					return kb * 1024
				}
			}
			break
		}
	}
	return 0
}

// computeAutoMemoryLimitBytes chooses a safe Go soft memory limit proportional to physical RAM
// so upgrading a VPS's RAM automatically scales node's GC target without manual systemd edits.
func computeAutoMemoryLimitBytes(totalBytes uint64) int64 {
	if totalBytes == 0 {
		return 0
	}
	const giB = 1024 * 1024 * 1024
	const miB = 1024 * 1024
	var limit uint64
	switch {
	case totalBytes <= 2*giB:
		limit = (totalBytes * 60) / 100
	case totalBytes <= 6*giB:
		limit = (totalBytes * 68) / 100
	default:
		limit = (totalBytes * 75) / 100
	}
	if limit < 256*miB {
		limit = 256 * miB
	}
	return int64(limit)
}

func configureAutoMemoryLimit() {
	if env := strings.TrimSpace(os.Getenv("GOMEMLIMIT")); env != "" {
		log.WithField("GOMEMLIMIT", env).Info("Using explicit GOMEMLIMIT from environment")
		return
	}
	total := readLinuxMemTotalBytes()
	limit := computeAutoMemoryLimitBytes(total)
	if limit <= 0 {
		return
	}
	debug.SetMemoryLimit(limit)
	log.WithFields(log.Fields{
		"hostRAM_MiB": total / (1024 * 1024),
		"goMemLimit_MiB": limit / (1024 * 1024),
	}).Info("Configured dynamic Go soft memory limit from host RAM")
}

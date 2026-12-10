//go:build !windows

package resources

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// processMemory returns VmRSS of this process and MemTotal (or the cgroup
// memory.max when it is smaller).
func processMemory() (uint64, uint64, error) {
	rss, err := procField("/proc/self/status", "VmRSS:")
	if err != nil {
		return 0, 0, err
	}
	total, err := procField("/proc/meminfo", "MemTotal:")
	if err != nil {
		return 0, 0, err
	}
	if b, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil && v < total {
			total = v
		}
	}
	return rss, total, nil
}

func procField(path, key string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, key) {
			fields := strings.Fields(strings.TrimPrefix(line, key))
			if len(fields) == 0 {
				break
			}
			v, err := strconv.ParseUint(fields[0], 10, 64)
			if err != nil {
				return 0, err
			}
			if len(fields) > 1 && fields[1] == "kB" {
				v *= 1024
			}
			return v, nil
		}
	}
	return 0, os.ErrNotExist
}

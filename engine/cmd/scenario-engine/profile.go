package main

import (
	"os"
	"runtime/pprof"
)

// Development aid: SE_CPUPROFILE=<file> writes a CPU profile of the run.
func init() {
	path := os.Getenv("SE_CPUPROFILE")
	if path == "" {
		return
	}
	f, err := os.Create(path)
	if err != nil {
		return
	}
	if pprof.StartCPUProfile(f) != nil {
		f.Close()
		return
	}
	stopProfile = func() { pprof.StopCPUProfile(); f.Close() }
}

var stopProfile = func() {}

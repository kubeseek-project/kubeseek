//go:build !windows

package main

import "os"

// restrictToOwner leaves the file to its owner (0600).
func restrictToOwner(f *os.File) error { return f.Chmod(0o600) }

// privateHint is the command that does it by hand.
func privateHint(path string) string { return "chmod 600 " + commandLine([]string{path}) }

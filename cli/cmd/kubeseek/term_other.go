//go:build !windows && !linux && !darwin

package main

import "os"

func enableVT(*os.File) bool { return true }

// termWidth is not known here: the default width is used.
func termWidth(*os.File) int { return 0 }

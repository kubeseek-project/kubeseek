//go:build !windows

package main

// osUILang: elsewhere the locale variables decide.
func osUILang() string { return "" }

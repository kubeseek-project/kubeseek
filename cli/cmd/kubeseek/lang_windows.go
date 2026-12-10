package main

import "syscall"

// osUILang is the Windows user UI language (GetUserDefaultUILanguage):
// Korean when the primary language id is LANG_KOREAN (0x12).
func osUILang() string {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GetUserDefaultUILanguage")
	if proc.Find() != nil {
		return ""
	}
	r, _, _ := proc.Call()
	switch {
	case r == 0:
		return ""
	case r&0x3ff == 0x12:
		return "ko"
	}
	return "en"
}

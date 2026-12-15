package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// The language picked on the first screen (Language · 언어), kept in the
// config directory (prefs.json) so kubeseek starts in it next time, also
// before anything is installed. --lang and KUBESEEK_LANG still come first;
// the locale variables and the OS language only after it (detectLang).

func init() {
	for k, v := range langPrefMessages {
		messages[k] = v
	}
}

var langPrefMessages = map[string][2]string{
	"home_lang":     {"Language · 언어", "언어 · Language"},
	"home_lang_now": {"English", "한국어"},
	"home_d_lang":   {"Enter: 한국어로 바꾸기 · kept for the next start (--lang or KUBESEEK_LANG still wins)", "Enter: switch to English · 다음에 켤 때도 이 언어 (--lang이나 KUBESEEK_LANG을 주면 그것을 따름)"},
	"home_lang_set": {"Language: English. KubeSeek starts in it next time too.", "언어: 한국어. 다음에 켤 때도 한국어로 뜹니다."},
	"e_lang_save":   {"the language is changed for now, but could not be saved: %s", "언어는 바꿨지만 저장하지 못했습니다: %s"},
}

// configDir is KubeSeek's config directory: KUBESEEK_CONFIG_DIR, else the
// OS's (os.UserConfigDir)/kubeseek.
func configDir(getenv func(string) string) (string, error) {
	if dir := getenv("KUBESEEK_CONFIG_DIR"); dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "kubeseek"), nil
}

type prefs struct {
	Lang string `json:"lang,omitempty"`
}

func prefsPath(getenv func(string) string) (string, error) {
	dir, err := configDir(getenv)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "prefs.json"), nil
}

// savedLang is the language picked on the first screen ("": none).
func savedLang(getenv func(string) string) string {
	path, err := prefsPath(getenv)
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var p prefs
	if json.Unmarshal(b, &p) != nil || p.Lang == "" {
		return ""
	}
	return normLang(p.Lang)
}

func saveLang(getenv func(string) string, lang string) error {
	path, err := prefsPath(getenv)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(prefs{Lang: lang}, "", "  ")
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// langItem switches the language of the screen and keeps it.
func (a *app) langItem() xItem {
	return xItem{label: padRight(a.t("home_lang"), 18) + "  " + a.c(cCyan, a.t("home_lang_now")), desc: a.t("home_d_lang"), act: func() (string, error) {
		next := map[string]string{"ko": "en", "en": "ko"}[a.lang]
		a.lang = next
		if err := saveLang(a.getenv, next); err != nil {
			return a.tf("e_lang_save", err), nil
		}
		return a.t("home_lang_set"), nil
	}}
}

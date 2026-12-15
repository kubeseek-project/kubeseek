package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The scan schedule in the time of this computer (ux-design 11.5). The
// CronJob keeps timeZone Etc/UTC: on Windows Go gives no zone name
// (time.Local is "Local"), only the offset, so a time chosen here is turned
// into a UTC cron by the offset, the day too when it moves. A zone whose
// offset changes in the year (summer time) is warned of: the scan then runs
// an hour off for part of it.

func init() {
	for k, v := range scheduleMessages {
		messages[k] = v
	}
}

var scheduleMessages = map[string][2]string{
	"cron_daily":   {"daily %s", "매일 %s"},
	"cron_weekly":  {"%s %s", "매주 %s %s"},
	"cron_hours":   {"every %d hours", "%d시간마다"},
	"cron_zone":    {"%s (%s)", "%s (%s)"},
	"wd_0":         {"Sundays", "일요일"},
	"wd_1":         {"Mondays", "월요일"},
	"wd_2":         {"Tuesdays", "화요일"},
	"wd_3":         {"Wednesdays", "수요일"},
	"wd_4":         {"Thursdays", "목요일"},
	"wd_5":         {"Fridays", "금요일"},
	"wd_6":         {"Saturdays", "토요일"},
	"zone_dst":     {"This computer's zone changes its offset in the year (%s / %s): the scan runs an hour off for part of it. A raw cron in UTC does not move.", "이 컴퓨터의 시간대는 1년 중 시차가 바뀝니다(%s / %s). 그동안 스캔이 1시간 어긋납니다. 직접 입력한 UTC cron은 움직이지 않습니다."},
	"e_clock_time": {"Give a time as HH:MM (00:00-23:59).", "시각을 HH:MM으로 주세요(00:00-23:59)."},
}

// zone is the offset of this computer's time: now, and in January and July
// (they differ where there is summer time).
type zone struct {
	off      int // seconds east of UTC, now
	jan, jul int
}

func localZone(now time.Time) zone {
	_, off := now.Zone()
	_, jan := time.Date(now.Year(), 1, 15, 12, 0, 0, 0, now.Location()).Zone()
	_, jul := time.Date(now.Year(), 7, 15, 12, 0, 0, 0, now.Location()).Zone()
	return zone{off: off, jan: jan, jul: jul}
}

func (z zone) dst() bool { return z.jan != z.jul }

// offText is an offset as UTC+09:00.
func offText(off int) string {
	sign := "+"
	if off < 0 {
		sign, off = "-", -off
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, off/3600, off%3600/60)
}

// toUTC turns a time of day here (and a weekday, -1: every day) into UTC
// by the offset: minute, hour, weekday.
func toUTC(wd, h, m, off int) (int, int, int) {
	t := (wd*24*60 + h*60 + m - off/60) % (7 * 24 * 60)
	if t < 0 {
		t += 7 * 24 * 60
	}
	if wd < 0 {
		t = ((h*60+m-off/60)%(24*60) + 24*60) % (24 * 60)
		return t % 60, t / 60, -1
	}
	return t % 60, t / 60 % 24, t / (24 * 60)
}

// fromUTC is toUTC the other way: UTC to the time here.
func fromUTC(wd, h, m, off int) (int, int, int) { return toUTC(wd, h, m, -off) }

// dailyCron is the UTC cron of every day at h:m here.
func dailyCron(h, m, off int) string {
	um, uh, _ := toUTC(-1, h, m, off)
	return fmt.Sprintf("%d %d * * *", um, uh)
}

// weeklyCron is the UTC cron of weekday wd (0 Sunday) at h:m here.
func weeklyCron(wd, h, m, off int) string {
	um, uh, uwd := toUTC(wd, h, m, off)
	return fmt.Sprintf("%d %d * * %d", um, uh, uwd)
}

// everyCron is the UTC cron of every n hours from midnight here: the hours
// listed, as a zone's offset need not be a multiple of n.
func everyCron(n, off int) string {
	var hours []int
	um := 0
	for h := 0; h < 24; h += n {
		var uh int
		um, uh, _ = toUTC(-1, h, 0, off)
		hours = append(hours, uh)
	}
	sort.Ints(hours)
	parts := make([]string, len(hours))
	for i, h := range hours {
		parts[i] = strconv.Itoa(h)
	}
	return fmt.Sprintf("%d %s * * *", um, strings.Join(parts, ","))
}

// parseClock reads HH:MM.
func parseClock(s string) (h, m int, ok bool) {
	hs, ms, found := strings.Cut(strings.TrimSpace(s), ":")
	if !found {
		return 0, 0, false
	}
	h, err1 := strconv.Atoi(hs)
	m, err2 := strconv.Atoi(ms)
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 || len(ms) != 2 {
		return 0, 0, false
	}
	return h, m, true
}

// describeCron says a UTC cron in the time here: "매일 12:00 (UTC+09:00)".
// "" for forms it does not know (ranges, steps of minutes, months, ...).
func (a *app) describeCron(cron string, off int) string {
	switch cron {
	case "@daily", "@midnight":
		cron = "0 0 * * *"
	case "@weekly":
		cron = "0 0 * * 0"
	}
	f := strings.Fields(cron)
	if len(f) != 5 || f[2] != "*" || f[3] != "*" {
		return ""
	}
	m, err := strconv.Atoi(f[0])
	if err != nil || m < 0 || m > 59 {
		return ""
	}
	zone := offText(off)
	clock := func(h, m int) string { return fmt.Sprintf("%02d:%02d", h, m) }
	// every n hours: */n, or the list everyCron writes
	if n, ok := strings.CutPrefix(f[1], "*/"); ok && f[4] == "*" {
		if k, err := strconv.Atoi(n); err == nil && k > 0 && 24%k == 0 {
			return a.tf("cron_hours", k)
		}
		return ""
	}
	hours := strings.Split(f[1], ",")
	var hs []int
	for _, x := range hours {
		h, err := strconv.Atoi(x)
		if err != nil || h < 0 || h > 23 {
			return ""
		}
		hs = append(hs, h)
	}
	if len(hs) > 1 {
		if f[4] != "*" || 24%len(hs) != 0 {
			return ""
		}
		n := 24 / len(hs)
		if everyCron(n, off) != fmt.Sprintf("%d %s * * *", m, f[1]) && everyCron(n, 0) != fmt.Sprintf("%d %s * * *", m, f[1]) {
			return ""
		}
		return a.tf("cron_hours", n)
	}
	if f[4] == "*" {
		lm, lh, _ := fromUTC(-1, hs[0], m, off)
		return a.tf("cron_zone", a.tf("cron_daily", clock(lh, lm)), zone)
	}
	wd, err := strconv.Atoi(f[4])
	if err != nil || wd < 0 || wd > 7 {
		return ""
	}
	lm, lh, lwd := fromUTC(wd%7, hs[0], m, off)
	return a.tf("cron_zone", a.tf("cron_weekly", a.t("wd_"+strconv.Itoa(lwd)), clock(lh, lm)), zone)
}

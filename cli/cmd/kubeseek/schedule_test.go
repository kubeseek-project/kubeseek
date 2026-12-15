package main

import (
	"testing"
	"time"
)

// TestScheduleZones: a time here becomes a UTC cron by the offset, the day
// too when it moves, in zones east and west and on the half hour; and the
// cron is said back in the time here.
func TestScheduleZones(t *testing.T) {
	a := &app{lang: "ko"}
	const kst, nyc, ind = 9 * 3600, -5 * 3600, 5*3600 + 1800
	for _, c := range []struct{ got, want string }{
		{dailyCron(12, 0, kst), "0 3 * * *"},
		{dailyCron(3, 0, kst), "0 18 * * *"},
		{weeklyCron(1, 8, 0, kst), "0 23 * * 0"}, // Monday 08:00 here: Sunday 23:00 UTC
		{weeklyCron(6, 22, 0, nyc), "0 3 * * 0"}, // Saturday 22:00 in New York: Sunday 03:00 UTC
		{weeklyCron(0, 2, 0, ind), "30 20 * * 6"},
		{dailyCron(0, 15, ind), "45 18 * * *"},
		{everyCron(6, kst), "0 3,9,15,21 * * *"},
		{everyCron(12, ind), "30 6,18 * * *"},
		{everyCron(1, 0), "0 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23 * * *"},
		{a.describeCron("0 3 * * *", kst), "매일 12:00 (UTC+09:00)"},
		{a.describeCron("0 23 * * 0", kst), "매주 월요일 08:00 (UTC+09:00)"},
		{a.describeCron("0 3 * * 0", nyc), "매주 토요일 22:00 (UTC-05:00)"},
		{a.describeCron("30 20 * * 6", ind), "매주 일요일 02:00 (UTC+05:30)"},
		{a.describeCron("0 3,9,15,21 * * *", kst), "6시간마다"},
		{a.describeCron("0 */4 * * *", kst), "4시간마다"},
		{a.describeCron("@daily", kst), "매일 09:00 (UTC+09:00)"},
		{a.describeCron("*/15 * * * *", kst), ""},
		{a.describeCron("0 3 1 * *", kst), ""},
		{a.describeCron("0 1,5 * * *", kst), ""},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	for _, c := range []struct {
		in   string
		h, m int
		ok   bool
	}{{"08:00", 8, 0, true}, {"23:59", 23, 59, true}, {"24:00", 0, 0, false}, {"8:5", 0, 0, false}, {"0800", 0, 0, false}} {
		if h, m, ok := parseClock(c.in); ok != c.ok || (ok && (h != c.h || m != c.m)) {
			t.Errorf("parseClock(%q) = %d %d %v", c.in, h, m, ok)
		}
	}
	if offText(kst) != "UTC+09:00" || offText(nyc) != "UTC-05:00" || offText(0) != "UTC+00:00" {
		t.Error("offText")
	}
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("no zone data:", err)
	}
	if z := localZone(time.Date(2026, 12, 15, 9, 0, 0, 0, ny)); !z.dst() || z.off != nyc {
		t.Errorf("New York: %+v", z)
	}
	if z := localZone(time.Date(2026, 12, 15, 9, 0, 0, 0, time.FixedZone("KST", kst))); z.dst() {
		t.Errorf("a fixed zone: %+v", z)
	}
}

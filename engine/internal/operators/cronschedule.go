package operators

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // time zone names resolve the same on every platform
)

// CronJob schedules. The API server validates
// spec.schedule with the standard cron parser the CronJob controller also
// uses (k8s.io/kubernetes pkg/util/parsers ParseCronScheduleWithPanicRecovery
// over github.com/robfig/cron/v3 ParseStandard): five fields minute, hour,
// day of month, month and day of week, or a descriptor (@yearly,
// @annually, @monthly, @weekly, @daily, @midnight, @hourly, @every
// <duration>), optionally behind a TZ=<zone> or CRON_TZ=<zone> prefix.
// Each field is a comma list of `*` or `?`, a value or a value range,
// each with an optional /step; months and weekdays also take their
// three-letter names. The controller then never starts a Job for a
// schedule that parses but names no existing day (a day of month the
// selected months do not have, e.g. 31 2): its next two run times
// coincide and it reports InvalidSchedule.

type cronBounds struct {
	min, max uint
	names    map[string]uint
}

var (
	cronMinutes = cronBounds{0, 59, nil}
	cronHours   = cronBounds{0, 23, nil}
	cronDom     = cronBounds{1, 31, nil}
	cronMonths  = cronBounds{1, 12, map[string]uint{"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
		"jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}}
	cronDow = cronBounds{0, 6, map[string]uint{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}}
)

const cronStar = uint64(1) << 63

// cronSchedule is a parsed schedule: the bit sets of the five fields (a
// field written as * or ? keeps the star bit), or a fixed interval.
type cronSchedule struct {
	minute, hour, dom, month, dow uint64
	every                         bool
}

// parseCronSchedule parses a schedule as ParseStandard does; a TZ prefix
// without a following space fails like the parser's recovered panic.
func parseCronSchedule(spec string) (*cronSchedule, error) {
	if spec == "" {
		return nil, fmt.Errorf("empty spec string")
	}
	if strings.HasPrefix(spec, "TZ=") || strings.HasPrefix(spec, "CRON_TZ=") {
		i := strings.Index(spec, " ")
		eq := strings.Index(spec, "=")
		if i < eq+1 {
			return nil, fmt.Errorf("invalid schedule format: slice bounds out of range")
		}
		if _, err := time.LoadLocation(spec[eq+1 : i]); err != nil {
			return nil, fmt.Errorf("provided bad location %s: %v", spec[eq+1:i], err)
		}
		spec = strings.TrimSpace(spec[i:])
	}
	if strings.HasPrefix(spec, "@") {
		return parseCronDescriptor(spec)
	}
	fields := strings.Fields(spec)
	if len(fields) != 5 {
		return nil, fmt.Errorf("expected exactly 5 fields, found %d: %s", len(fields), fields)
	}
	var s cronSchedule
	var err error
	for i, b := range []struct {
		dst *uint64
		r   cronBounds
	}{{&s.minute, cronMinutes}, {&s.hour, cronHours}, {&s.dom, cronDom}, {&s.month, cronMonths}, {&s.dow, cronDow}} {
		if *b.dst, err = cronField(fields[i], b.r); err != nil {
			return nil, err
		}
	}
	return &s, nil
}

func parseCronDescriptor(d string) (*cronSchedule, error) {
	all := func(r cronBounds) uint64 { return cronBits(r.min, r.max, 1) | cronStar }
	switch d {
	case "@yearly", "@annually":
		return &cronSchedule{minute: 1, hour: 1, dom: 1 << 1, month: 1 << 1, dow: all(cronDow)}, nil
	case "@monthly":
		return &cronSchedule{minute: 1, hour: 1, dom: 1 << 1, month: all(cronMonths), dow: all(cronDow)}, nil
	case "@weekly":
		return &cronSchedule{minute: 1, hour: 1, dom: all(cronDom), month: all(cronMonths), dow: 1}, nil
	case "@daily", "@midnight":
		return &cronSchedule{minute: 1, hour: 1, dom: all(cronDom), month: all(cronMonths), dow: all(cronDow)}, nil
	case "@hourly":
		return &cronSchedule{minute: 1, hour: all(cronHours), dom: all(cronDom), month: all(cronMonths), dow: all(cronDow)}, nil
	}
	const every = "@every "
	if strings.HasPrefix(d, every) {
		// any duration: one shorter than a second runs every second
		if _, err := time.ParseDuration(d[len(every):]); err != nil {
			return nil, fmt.Errorf("failed to parse duration %s: %s", d, err)
		}
		return &cronSchedule{every: true}, nil
	}
	return nil, fmt.Errorf("unrecognized descriptor: %s", d)
}

// cronField: a comma-separated list of ranges (empty items are skipped).
func cronField(field string, r cronBounds) (uint64, error) {
	var bits uint64
	for _, expr := range strings.FieldsFunc(field, func(c rune) bool { return c == ',' }) {
		b, err := cronRange(expr, r)
		if err != nil {
			return 0, err
		}
		bits |= b
	}
	return bits, nil
}

func cronRange(expr string, r cronBounds) (uint64, error) {
	rangeAndStep := strings.Split(expr, "/")
	lowAndHigh := strings.Split(rangeAndStep[0], "-")
	single := len(lowAndHigh) == 1
	var start, end, step uint
	var extra uint64
	var err error
	if lowAndHigh[0] == "*" || lowAndHigh[0] == "?" {
		start, end, extra = r.min, r.max, cronStar
	} else {
		if start, err = cronIntOrName(lowAndHigh[0], r.names); err != nil {
			return 0, err
		}
		switch len(lowAndHigh) {
		case 1:
			end = start
		case 2:
			if end, err = cronIntOrName(lowAndHigh[1], r.names); err != nil {
				return 0, err
			}
		default:
			return 0, fmt.Errorf("too many hyphens: %s", expr)
		}
	}
	switch len(rangeAndStep) {
	case 1:
		step = 1
	case 2:
		if step, err = cronInt(rangeAndStep[1]); err != nil {
			return 0, err
		}
		if single {
			end = r.max // N/step means N-max/step
		}
		if step > 1 {
			extra = 0
		}
	default:
		return 0, fmt.Errorf("too many slashes: %s", expr)
	}
	switch {
	case start < r.min:
		return 0, fmt.Errorf("beginning of range (%d) below minimum (%d): %s", start, r.min, expr)
	case end > r.max:
		return 0, fmt.Errorf("end of range (%d) above maximum (%d): %s", end, r.max, expr)
	case start > end:
		return 0, fmt.Errorf("beginning of range (%d) beyond end of range (%d): %s", start, end, expr)
	case step == 0:
		return 0, fmt.Errorf("step of range should be a positive number: %s", expr)
	}
	return cronBits(start, end, step) | extra, nil
}

func cronIntOrName(expr string, names map[string]uint) (uint, error) {
	if n, ok := names[strings.ToLower(expr)]; ok {
		return n, nil
	}
	return cronInt(expr)
}

func cronInt(expr string) (uint, error) {
	n, err := strconv.Atoi(expr)
	if err != nil {
		return 0, fmt.Errorf("failed to parse int from %s: %s", expr, err)
	}
	if n < 0 {
		return 0, fmt.Errorf("negative number (%d) not allowed: %s", n, expr)
	}
	return uint(n), nil
}

func cronBits(min, max, step uint) uint64 {
	var bits uint64
	for i := min; i <= max; i += step {
		bits |= 1 << i
	}
	return bits
}

// cronDaysIn is the most days a month has (February in a leap year: the
// controller's search spans more than four years).
var cronDaysIn = [13]uint{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}

// fires: the schedule has a run time. Day of month and day of week are
// both required when either is written as * or ?, otherwise either
// suffices; a day of week is in every month, a day of month only in the
// months that have it.
func (s *cronSchedule) fires() bool {
	if s.every {
		return true
	}
	domExists := false
	for m := uint(1); m <= 12; m++ {
		if s.month&(1<<m) == 0 {
			continue
		}
		for d := uint(1); d <= cronDaysIn[m]; d++ {
			if s.dom&(1<<d) != 0 {
				domExists = true
			}
		}
	}
	dowAny := s.dow&cronBits(0, 6, 1) != 0
	if s.dom&cronStar != 0 || s.dow&cronStar != 0 {
		return domExists && dowAny
	}
	return domExists || dowAny
}

// validTimeZoneCharacters and checkCronTimeZone follow the CronJob
// validation of spec.timeZone (an IANA name, not Local) and the
// controller, which starts no Job for a zone it cannot load.
var validTimeZoneCharacters = regexp.MustCompile(`^[A-Za-z\.\-_0-9+]{1,14}$`)

func checkCronTimeZone(tz string) error {
	if tz == "" {
		return fmt.Errorf("timeZone must be nil or non-empty string")
	}
	for _, part := range strings.Split(tz, "/") {
		if part == "." || part == ".." || strings.HasPrefix(part, "-") || !validTimeZoneCharacters.MatchString(part) {
			return fmt.Errorf("unknown time zone %s", tz)
		}
	}
	if strings.EqualFold(tz, "Local") {
		return fmt.Errorf("timeZone must be an explicit time zone")
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return err
	}
	return nil
}

package operators

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/kubeseek-project/kubeseek/engine/internal/evaluate"
)

type cronCases struct {
	Schedules []struct {
		Schedule string `json:"schedule"`
		Parses   bool   `json:"parses"`
		Fires    bool   `json:"fires"`
	} `json:"schedules"`
	TimeZones []struct {
		TimeZone string `json:"time_zone"`
		Valid    bool   `json:"valid"`
	} `json:"time_zones"`
}

func loadCronCases(t *testing.T) cronCases {
	t.Helper()
	raw, err := os.ReadFile("testdata/cronschedules.json")
	if err != nil {
		t.Fatal(err)
	}
	var c cronCases
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// The schedule.configured check follows the API server's
// CronJob validation and the CronJob controller. The table's parse column
// is checked against the upstream validators by internal/facts
// TestAPIRequestCorpus; before, any five words or any @ word passed.
func TestScheduleConfiguredStrict(t *testing.T) {
	c := loadCronCases(t)
	verdict := func(def map[string]any) string {
		r := scheduleConfigured(nil, map[string]any{"schedule": def})
		return r.Value.Letter() + ":" + r.Reason
	}
	for _, s := range c.Schedules {
		created := verdict(map[string]any{"schedule": s.Schedule, "hypothetical": true, "attacker_defined": true})
		observed := verdict(map[string]any{"schedule": s.Schedule})
		var wantCreated, wantObserved string
		switch {
		case !s.Parses:
			wantObserved = "F:schedule_expression_invalid"
		case !s.Fires:
			wantObserved = "F:schedule_never_fires"
		default:
			wantObserved = "T:schedule_configured"
		}
		wantCreated = wantObserved
		if strings.Contains(s.Schedule, "TZ") {
			wantCreated = "F:schedule_tz_prefix_rejected"
		}
		if created != wantCreated || observed != wantObserved {
			t.Errorf("%q: created %s (want %s), observed %s (want %s)", s.Schedule, created, wantCreated, observed, wantObserved)
		}
	}
	for _, z := range c.TimeZones {
		got := verdict(map[string]any{"schedule": "0 0 * * *", "time_zone": z.TimeZone, "hypothetical": true})
		want := "T:schedule_configured"
		if !z.Valid {
			want = "F:schedule_time_zone_invalid"
		}
		if got != want {
			t.Errorf("time zone %q: %s, want %s", z.TimeZone, got, want)
		}
	}
	if r := scheduleConfigured(nil, map[string]any{"schedule": map[string]any{"schedule": "* * * * *", "suspend": true}}); r.Value != evaluate.False {
		t.Error("a suspended schedule starts no Job")
	}
	if r := scheduleConfigured(nil, map[string]any{"schedule": map[string]any{"schedule": ""}}); r.Value != evaluate.Unknown {
		t.Error("an unknown schedule is not decided")
	}
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
)

// Risk acceptance: --exceptions FILE marks the
// paths that hold and that the file covers as accepted. Nothing is hidden
// and no verdict changes: the summary tags them, --fail-on-paths counts
// only the others, csv gets an exception column and ocsf/asff export them
// as suppressed. scan keeps a copy in the results directory, which report
// DIR uses when not given --exceptions. The file is the approval: it is
// reviewed where it is kept.

// exceptionsFile is the copy kept in a results directory.
const exceptionsFile = "exceptions.yaml"

func init() {
	for k, v := range exceptionMessages {
		messages[k] = v
	}
	ownArgs["f_exceptions"] = "FILE"
	ownArgs["f_exceptions_rep"] = "FILE"
}

var exceptionMessages = map[string][2]string{
	"f_exceptions": {"risk acceptance file (kubeseek.exceptions.v1): the paths it covers are marked accepted, not hidden; --fail-on-paths counts only the others",
		"위험 수용 파일(kubeseek.exceptions.v1). 덮는 경로는 숨기지 않고 수용으로 표시하며, --fail-on-paths는 나머지만 셈"},
	"f_exceptions_rep": {"risk acceptance file (kubeseek.exceptions.v1) for text, csv, ocsf and asff (default: " + exceptionsFile + " in the results directory)",
		"text·csv·ocsf·asff에 적용할 위험 수용 파일(kubeseek.exceptions.v1, 기본: 결과 폴더의 " + exceptionsFile + ")"},
	"e_exceptions":    {"exceptions file %s: %v", "예외 파일 %s: %v"},
	"e_exc_scenario":  {"exceptions file %s: exception %s names scenario %s, which is not in the catalog", "예외 파일 %s: 예외 %s의 시나리오 %s가 카탈로그에 없음"},
	"e_exc_path":      {"exceptions file %s: exception %s names path %s, which scenario %s does not have", "예외 파일 %s: 예외 %s의 경로 %s가 시나리오 %s에 없음"},
	"w_exc_expired":   {"exceptions past their expiry, not applied: %s", "만료되어 적용하지 않은 예외: %s"},
	"sum_exc":         {"Risk accepted  %d accepted · %d partially accepted · %d open  (%s)", "위험 수용  수용 %d · 일부 수용 %d · 열림 %d  (%s)"},
	"sum_exc_acc":     {"accepted %d", "수용 %d"},
	"sum_exc_part":    {"partially accepted %d", "일부 수용 %d"},
	"sum_exc_conns":   {"Partially accepted: exceptions cover only some connections of %d paths. These count as open.", "일부 수용: 경로 %d개는 예외가 일부 연결만 덮음. 열린 경로로 셈."},
	"sum_exc_witness": {"Partially accepted: every connection shown of %d paths is covered, but some ways they hold were not determined or not kept, so they count as open.", "일부 수용: 경로 %d개는 보이는 연결이 모두 예외에 걸리지만, 판정하지 못했거나 보존하지 않은 관측 사례가 있어 열린 경로로 셈."},
	"sum_exc_unused":  {"Exceptions that cover nothing (to clean up): %s", "아무 경로에도 걸리지 않은 예외(정리 대상): %s"},
	"sum_exc_other":   {"Exceptions for another cluster, not applied: %s", "다른 클러스터용이라 적용하지 않은 예외: %s"},
}

// excIn is an exceptions file read for one invocation.
type excIn struct {
	file string // as given
	raw  []byte
	set  *exceptions.Set
}

// readExceptions reads and checks an exceptions file. A file that cannot
// be read or parsed, or an exception naming a scenario or path the catalog
// does not have, is a usage error (as a bad --criteria file).
func (a *app) readExceptions(file string, dirs []string) (*excIn, error) {
	x, err := a.parseExceptions(file)
	if err != nil {
		return nil, err
	}
	set := x.set
	if len(set.Scenarios()) > 0 {
		cat, err := a.catalog(dirs)
		if err != nil {
			return nil, err
		}
		paths := map[string]map[string]bool{}
		for _, d := range cat.Definitions {
			paths[d.ID] = map[string]bool{}
			for _, p := range d.PathIDs {
				paths[d.ID][p] = true
			}
		}
		for _, e := range set.Exceptions {
			if e.IsCheck() { // checked against the check ids (resolveCheckExc)
				continue
			}
			ps, ok := paths[e.Scenario]
			if !ok {
				return nil, withHints(usageErr(errors.New(a.tf("e_exc_scenario", file, e.ID, e.Scenario))), a.hint("h_list"))
			}
			if e.Path != "" && !ps[e.Path] {
				return nil, usageErr(errors.New(a.tf("e_exc_path", file, e.ID, e.Path, e.Scenario)))
			}
		}
	}
	return x, nil
}

// parseExceptions reads an exceptions file and checks its form only (checks
// DIR: the path exceptions do not matter there).
func (a *app) parseExceptions(file string) (*excIn, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, usageErr(errors.New(a.tf("e_exceptions", file, err)))
	}
	set, err := exceptions.Parse(raw)
	var ke *exceptions.KindError
	if errors.As(err, &ke) { // in plain words, before the schema's
		key := map[string]string{exceptions.KindBoth: "e_exc_scenario_or_check", exceptions.KindNeither: "e_exc_no_kind",
			exceptions.KindCheckPath: "e_exc_check_path"}[ke.Problem]
		if key == "" {
			return nil, usageErr(errors.New(a.tf("e_exceptions", file, err)))
		}
		return nil, usageErr(errors.New(a.tf(key, file, ke.Exception)))
	}
	if err != nil {
		return nil, usageErr(errors.New(a.tf("e_exceptions", file, err)))
	}
	return &excIn{file: file, raw: raw, set: set}, nil
}

// hasChecks: the file has posture check exceptions.
func (x *excIn) hasChecks() bool { return x != nil && len(x.set.Checks()) > 0 }

// resolveCheckExc checks the check exceptions against the check ids and
// aliases of names: an unknown check is a usage error, an alias a warning.
func (a *app) resolveCheckExc(x *excIn, names exceptions.CheckNames) error {
	if !x.hasChecks() {
		return nil
	}
	renamed, err := x.set.ResolveChecks(names)
	var ue *exceptions.UnknownCheckError
	if errors.As(err, &ue) {
		return usageErr(errors.New(a.tf("e_exc_check_unknown", x.file, ue.Exception, ue.Check)))
	}
	if err != nil {
		return usageErr(errors.New(a.tf("e_exceptions", x.file, err)))
	}
	for _, r := range renamed {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_exc_check_alias", r.Exception, r.Alias, r.Check))
	}
	return nil
}

// checkNames are the ids and aliases of the engine's checks (check --list),
// for checking an exceptions file (and any --custom-checks files) before
// anything is collected.
func (a *app) checkNames(customChecks []string) (exceptions.CheckNames, error) {
	args := []string{"check", "--list"}
	for _, p := range customChecks {
		args = append(args, "--custom-checks", p)
	}
	out, err := a.engine(args...)
	if err != nil {
		var te *toolError
		if a.ctx.Err() == nil && errors.As(err, &te) && te.code == 2 {
			return nil, usageErr(errors.New(te.msg))
		}
		return nil, toolFailed(err, nil)
	}
	var doc struct {
		Checks []struct {
			ID      string   `json:"id"`
			Aliases []string `json:"aliases"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, runtimeErr(fmt.Errorf("%s check --list: %v", engineTool, err))
	}
	n := exceptions.CheckNames{}
	for _, c := range doc.Checks {
		n[c.ID] = c.ID
		for _, al := range c.Aliases {
			n[al] = c.ID
		}
	}
	return n, nil
}

// applyCheckExc applies the check exceptions to a checks file of cluster
// clusterID; nil without a file. It warns about expired exceptions.
func (a *app) applyCheckExc(x *excIn, res *checks.Results, clusterID string) *exceptions.ChecksResult {
	if x == nil || res == nil {
		return nil
	}
	now := time.Now()
	if a.now != nil {
		now = a.now()
	}
	r := exceptions.ApplyChecks(x.set, res, clusterID, now)
	if len(r.Expired) > 0 && a.stderr != nil {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_exc_expired", strings.Join(r.Expired, ", ")))
	}
	return r
}

// excUntil is "id (until YYYY-MM-DD)" for exception ids of x.
func (a *app) excUntil(x *excIn, ids []string) string {
	var out []string
	for _, id := range ids {
		s := id
		if x != nil {
			for i := range x.set.Exceptions {
				if e := &x.set.Exceptions[i]; e.ID == id {
					s = a.tf("chk_exc_until", id, e.Expires) // as the file writes it
				}
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// keep writes the copy of the file into the results directory dir.
func (x *excIn) keep(dir string) (bool, error) {
	if x == nil {
		return false, nil
	}
	dst := filepath.Join(dir, exceptionsFile)
	if same(x.file, dst) {
		return true, nil
	}
	return true, writeAtomic(dst, x.raw)
}

func same(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// apply marks the paths of a digest; it warns about expired exceptions.
func (a *app) applyExceptions(x *excIn, d *digestDoc) *exceptions.Result {
	if x == nil {
		return nil
	}
	now := time.Now()
	if a.now != nil {
		now = a.now()
	}
	res := exceptions.Apply(x.set, excDigest(d), now)
	if len(res.Expired) > 0 && a.stderr != nil {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_exc_expired", strings.Join(res.Expired, ", ")))
	}
	return res
}

// excDigest is the digest as the shared exceptions code reads it.
func excDigest(d *digestDoc) *exceptions.Digest {
	out := &exceptions.Digest{ClusterID: d.ClusterID, ObjectNames: d.ObjectNames, Names: map[string]exceptions.Name{}}
	for uid, n := range d.Names {
		out.Names[uid] = exceptions.Name{Kind: n.Kind, Namespace: n.Namespace, Name: n.Name}
	}
	for _, p := range d.Paths {
		dp := exceptions.DigestPath{Scenario: p.Scenario, Path: p.Path, Value: p.Value, Retention: p.Retention}
		for _, c := range p.Connections {
			dp.Connections = append(dp.Connections, exceptions.Connection{Source: c.Source, Via: c.Via, Target: c.Target})
		}
		out.Paths = append(out.Paths, dp)
	}
	return out
}

// accepted is what an export says of a path the exceptions accept: the
// earliest expiry among them, their ids and reasons.
type accepted struct {
	until   time.Time
	ids     []string
	reasons []string
}

func (x *excIn) accepted(p *exceptions.PathResult) *accepted {
	if x == nil || p == nil || p.State != exceptions.Accepted {
		return nil
	}
	return x.acceptedIDs(p.Exceptions)
}

// acceptedIDs is what an export says of what exceptions ids accept.
func (x *excIn) acceptedIDs(ids []string) *accepted {
	if x == nil {
		return nil
	}
	byID := map[string]*exceptions.Exception{}
	for i := range x.set.Exceptions {
		byID[x.set.Exceptions[i].ID] = &x.set.Exceptions[i]
	}
	out := &accepted{ids: append([]string(nil), ids...)}
	sort.Strings(out.ids)
	for _, id := range out.ids {
		e := byID[id]
		if e == nil {
			continue
		}
		if out.until.IsZero() || e.Expiry().Before(out.until) {
			out.until = e.Expiry()
		}
		out.reasons = append(out.reasons, e.Reason)
	}
	return out
}

// comment is the line the server's export gives an accepted finding.
func (s *accepted) comment() string {
	return "Risk accepted until " + s.until.UTC().Format(time.RFC3339) + ": " + strings.Join(s.reasons, " / ")
}

// csvCell is the exception column of a path: its state and the exceptions
// that cover it, empty when none does.
func excCell(p *exceptions.PathResult) string {
	if p == nil || len(p.Exceptions) == 0 {
		return ""
	}
	return string(p.State) + ": " + strings.Join(p.Exceptions, ", ")
}

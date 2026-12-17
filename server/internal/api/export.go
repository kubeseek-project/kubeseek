package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/kubeseek-project/kubeseek/contracts/checks"
	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
	"github.com/kubeseek-project/kubeseek/server/internal/store"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// Export of an evaluation's established paths as standard findings:
// `kubeseek report DIR/report.json --format ocsf|asff` on the evaluation's
// directory, so the findings are made in one place, the CLI. One TRUE
// path is one finding; FALSE and UNKNOWN paths are no findings. The
// approved, unexpired exceptions go to the CLI as an exceptions file
// (--exceptions): a path they accept is a suppressed finding. The OCSF
// document's header counts the paths and gives the exceptions file's
// sha256; an ASFF document is only {"Findings": [...]}, as Security Hub takes
// it, split into a zip past 100 findings (writeASFF). The evaluation id is
// the directory's name, which is the evaluation's id.

var (
	awsAccountRE = regexp.MustCompile(`^[0-9]{12}$`)
	awsRegionRE  = regexp.MustCompile(`^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-[0-9]$`)
	productArnRE = regexp.MustCompile(`^arn:aws(-cn|-us-gov)?:securityhub:[a-z0-9-]+:[0-9]{12}:product/[A-Za-z0-9_./-]+$`)
)

// exportExceptions writes the approved path exceptions of the paths of d
// (findings are paths; check exceptions stay out) into a
// temporary exceptions file, sorted by id. It returns "" when there are
// none. Exceptions of paths the evaluation does not have accept nothing in
// it; leaving them out keeps the CLI from refusing a scenario its catalog
// no longer has.
func (s *server) exportExceptions(d *digestDoc) (string, error) {
	have := map[string]bool{}
	for _, raw := range d.Paths {
		var p digestPath
		if json.Unmarshal(raw, &p) == nil {
			have[p.Scenario+"/"+p.Path] = true
		}
	}
	return s.exceptionsFile(func(e exceptions.Exception) bool { return !e.IsCheck() && have[e.Scenario+"/"+e.Path] })
}

// checkExceptionsFile writes the approved check exceptions that name a check
// of res (by ID or alias) into a temporary exceptions file, "" when there
// are none. One naming a check res does not have accepts nothing in it, and
// the CLI would refuse the file for it.
func (s *server) checkExceptionsFile(res *checks.Results) (string, error) {
	names := exceptions.NamesOf(res)
	return s.exceptionsFile(func(e exceptions.Exception) bool {
		_, ok := names[e.Check]
		return e.IsCheck() && ok
	})
}

// exceptionsFile writes the approved, unexpired exceptions keep takes into a
// temporary exceptions file, sorted by id; "" when keep takes none.
func (s *server) exceptionsFile(keep func(exceptions.Exception) bool) (string, error) {
	set, _, err := s.approved()
	if err != nil {
		return "", err
	}
	out := exceptions.Set{Format: exceptions.Format, Exceptions: []exceptions.Exception{}}
	for _, e := range set.Exceptions {
		if keep(e) {
			out.Exceptions = append(out.Exceptions, e)
		}
	}
	if len(out.Exceptions) == 0 {
		return "", nil
	}
	sort.Slice(out.Exceptions, func(i, j int) bool { return out.Exceptions[i].ID < out.Exceptions[j].ID })
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp("", "kubeseek-exceptions-*.json")
	if err != nil {
		return "", err
	}
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func (s *server) export(w http.ResponseWriter, r *http.Request) {
	e, ok := s.succeeded(w, r)
	if !ok {
		return
	}
	format := r.PathValue("format")
	switch format {
	case "checks-csv", "checks-ocsf", "checks-asff":
		s.exportChecks(w, r, e, format)
		return
	}
	args := []string{"report", filepath.Join(s.Store.Dir(e.ID), bundle.Report), "--format", format}
	switch format {
	case "ocsf":
	case "asff":
		aws, ok := awsTarget(w, r)
		if !ok {
			return
		}
		args = append(args, aws...)
	default:
		writeError(w, http.StatusNotFound, "not_found", "export format is ocsf, asff, checks-csv, checks-ocsf or checks-asff")
		return
	}
	d, err := s.readDigest(e)
	if err != nil {
		s.fail(w, err)
		return
	}
	exc, err := s.exportExceptions(d)
	if err != nil {
		s.fail(w, err)
		return
	}
	if exc != "" {
		defer os.Remove(exc)
		args = append(args, "--exceptions", exc)
	}
	var out bytes.Buffer
	if err := s.Tools.Run(r.Context(), tools.CLI, args, &out, nil); err != nil {
		s.fail(w, err)
		return
	}
	s.record(r, "export."+format, e.ID, "")
	if format == "asff" {
		writeASFF(w, e.ID+"-"+format, r.URL.Query().Get("region"), out.Bytes())
		return
	}
	w.Header().Set("Content-Type", jsonType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": e.ID + "-" + format + ".json"}))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Bytes())
}

// awsTarget is the Security Hub target an ASFF export needs, as CLI flags;
// false after answering 400 when one is missing or malformed.
func awsTarget(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	q := r.URL.Query()
	account, region, product := q.Get("aws_account_id"), q.Get("region"), q.Get("product_arn")
	if !awsAccountRE.MatchString(account) || !awsRegionRE.MatchString(region) || !productArnRE.MatchString(product) {
		badRequest(w, "asff needs aws_account_id (12 digits), region and product_arn (arn:aws:securityhub:…:product/…)")
		return nil, false
	}
	return []string{"--aws-account-id", account, "--aws-region", region, "--aws-product-arn", product}, true
}

// exportChecks is the posture checks of an evaluation as a file the CLI
// writes: `kubeseek checks DIR --format csv|ocsf|asff --result all` on the
// evaluation's directory. checks-csv is one row per check and object;
// checks-ocsf and checks-asff one finding per check and object, passing ones
// included so a fixed finding resolves. The approved check exceptions go
// with --exceptions: they fill the CSV's exception column and suppress the
// findings they accept; the results stay the engine's. lang (ko, the
// default, or en) is the language of the CSV's titles; the findings' texts
// are English as the CLI writes them. checks-asff takes the Security Hub
// target as the path ASFF export does, and is split the same way. infra=exclude leaves out every object
// the engine marked as node infrastructure (--exclude-infra); the default,
// include, exports them all.
func (s *server) exportChecks(w http.ResponseWriter, r *http.Request, e *store.Evaluation, format string) {
	kind := format[len("checks-"):]
	lang := r.URL.Query().Get("lang")
	switch lang {
	case "":
		lang = "ko"
	case "ko", "en":
	default:
		badRequest(w, "lang must be ko or en")
		return
	}
	infra := r.URL.Query().Get("infra")
	switch infra {
	case "", "include":
		infra = ""
	case "exclude":
	default:
		badRequest(w, "infra must be include or exclude")
		return
	}
	args := []string{"checks", s.Store.Dir(e.ID), "--format", kind, "--result", "all"}
	if infra == "exclude" {
		args = append(args, "--exclude-infra")
	}
	if kind == "csv" {
		args = append(args, "--lang", lang)
	}
	if kind == "asff" {
		aws, ok := awsTarget(w, r)
		if !ok {
			return
		}
		args = append(args, aws...)
	}
	res, err := s.loadChecks(e)
	if os.IsNotExist(err) {
		writeError(w, http.StatusNotFound, "no_checks", "the evaluation has no posture check results")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	exc, err := s.checkExceptionsFile(res)
	if err != nil {
		s.fail(w, err)
		return
	}
	if exc != "" {
		defer os.Remove(exc)
		args = append(args, "--exceptions", exc)
	}
	var out bytes.Buffer
	if err := s.Tools.Run(r.Context(), tools.CLI, args, &out, nil); err != nil {
		s.fail(w, err)
		return
	}
	detail := ""
	if infra != "" {
		detail = "infra=" + infra
	}
	s.record(r, "export."+format, e.ID, detail)
	if kind == "asff" {
		writeASFF(w, e.ID+"-"+format, r.URL.Query().Get("region"), out.Bytes())
		return
	}
	if kind != "csv" {
		w.Header().Set("Content-Type", jsonType)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": e.ID + "-" + format + ".json"}))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out.Bytes())
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": e.ID + "-checks.csv"}))
	w.WriteHeader(http.StatusOK)
	// a byte order mark, as the CLI writes into a file, so a spreadsheet reads the Korean as UTF-8
	if !bytes.HasPrefix(out.Bytes(), []byte("\uFEFF")) {
		_, _ = w.Write([]byte("\uFEFF"))
	}
	_, _ = w.Write(out.Bytes())
}

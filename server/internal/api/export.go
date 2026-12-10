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

	"github.com/kubeseek-project/kubeseek/contracts/exceptions"
	"github.com/kubeseek-project/kubeseek/server/internal/bundle"
	"github.com/kubeseek-project/kubeseek/server/internal/tools"
)

// Export of an evaluation's established paths as standard findings:
// `kubeseek report DIR/report.json --format ocsf|asff` on the evaluation's
// directory, so the findings are made in one place, the CLI. One TRUE
// path is one finding; FALSE and UNKNOWN paths are no findings and the
// header counts them. The
// approved, unexpired exceptions go to the CLI as an exceptions file
// (--exceptions): a path they accept is a suppressed finding and the header
// gives the file's sha256. The evaluation id is the directory's name, which
// is the evaluation's id.

var (
	awsAccountRE = regexp.MustCompile(`^[0-9]{12}$`)
	awsRegionRE  = regexp.MustCompile(`^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-[0-9]$`)
	productArnRE = regexp.MustCompile(`^arn:aws(-cn|-us-gov)?:securityhub:[a-z0-9-]+:[0-9]{12}:product/[A-Za-z0-9_./-]+$`)
)

// exportExceptions writes the approved exceptions of the paths of d into a
// temporary exceptions file, sorted by id. It returns "" when there are
// none. Exceptions of paths the evaluation does not have accept nothing in
// it; leaving them out keeps the CLI from refusing a scenario its catalog
// no longer has.
func (s *server) exportExceptions(d *digestDoc) (string, error) {
	set, _, err := s.approved()
	if err != nil {
		return "", err
	}
	have := map[string]bool{}
	for _, raw := range d.Paths {
		var p digestPath
		if json.Unmarshal(raw, &p) == nil {
			have[p.Scenario+"/"+p.Path] = true
		}
	}
	out := exceptions.Set{Format: exceptions.Format, Exceptions: []exceptions.Exception{}}
	for _, e := range set.Exceptions {
		if have[e.Scenario+"/"+e.Path] {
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
	q := r.URL.Query()
	account, region, product := q.Get("aws_account_id"), q.Get("region"), q.Get("product_arn")
	args := []string{"report", filepath.Join(s.Store.Dir(e.ID), bundle.Report), "--format", format}
	switch format {
	case "ocsf":
	case "asff":
		if !awsAccountRE.MatchString(account) || !awsRegionRE.MatchString(region) || !productArnRE.MatchString(product) {
			badRequest(w, "asff needs aws_account_id (12 digits), region and product_arn (arn:aws:securityhub:…:product/…)")
			return
		}
		args = append(args, "--aws-account-id", account, "--aws-region", region, "--aws-product-arn", product)
	default:
		writeError(w, http.StatusNotFound, "not_found", "export format is ocsf or asff")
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
	w.Header().Set("Content-Type", jsonType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": e.ID + "-" + format + ".json"}))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Bytes())
}

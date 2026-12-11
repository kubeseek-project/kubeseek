package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestASFFSaved: at a terminal report --format asff asks for a missing AWS
// target and saves it; next time it asks whether the saved one is right,
// and a no asks again. Without a terminal the saved target is used as it is.
func TestASFFSaved(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if r := runApp(t, "", "scan", collected(t), "-o", out, "--scenario", recScenario); r.code != exitOK {
		t.Fatalf("scan: exit %d\n%s", r.code, r.stderr)
	}
	cfg := t.TempDir()
	file := filepath.Join(cfg, "asff.json")
	own := func(region string) string {
		return "arn:aws:securityhub:" + region + ":123456789012:product/123456789012/default"
	}
	run := func(tty bool, input string, args ...string) result {
		t.Helper()
		return runAppWith(t, "", "", func(a *app) {
			get := a.getenv
			a.getenv = func(k string) string {
				if k == "KUBESEEK_CONFIG_DIR" {
					return cfg
				}
				return get(k)
			}
			a.stdin = strings.NewReader(input)
			a.in, a.tty = tty, tty
		}, append([]string{"report", out, "--format", "asff"}, args...)...)
	}
	saved := func() asffSaved {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var s asffSaved
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	arn := func(r result) bool { return strings.Contains(r.stdout, `"ProductArn": "`) }

	// nothing saved: asked (a wrong account is asked again), then saved
	r := run(true, "1234\n123456789012\nap-northeast-2\n\n")
	if r.code != exitOK || !strings.Contains(r.stdout, `"ProductArn": "`+own("ap-northeast-2")+`"`) ||
		!strings.Contains(r.stderr, "ASFF needs the AWS account") || !strings.Contains(r.stderr, `"1234" is not a valid AWS account`) || !strings.Contains(r.stderr, "Saved to "+file) {
		t.Fatalf("first export: exit %d\n%s\n%s", r.code, r.stderr, r.stdout)
	}
	if s := saved(); s != (asffSaved{Account: "123456789012", Region: "ap-northeast-2"}) {
		t.Errorf("saved %+v (the account's own product is not saved)", s)
	}
	if st, err := os.Stat(file); err == nil && st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("saved file mode %v", st.Mode())
	}

	// saved: shown and confirmed with Enter
	r = run(true, "\n")
	if r.code != exitOK || !arn(r) || !strings.Contains(r.stderr, "ASFF findings go to:") || !strings.Contains(r.stderr, "123456789012") ||
		!strings.Contains(r.stderr, "Export with these? [Y/n]") || strings.Contains(r.stderr, "Saved to") {
		t.Errorf("confirmed export: exit %d\n%s", r.code, r.stderr)
	}

	// no: asked again with the saved values offered, the new ones saved
	r = run(true, "n\n\nus-east-1\n\n")
	if r.code != exitOK || !strings.Contains(r.stdout, own("us-east-1")) || !strings.Contains(r.stderr, "[Enter: 123456789012]") {
		t.Errorf("changed export: exit %d\n%s", r.code, r.stderr)
	}
	if s := saved(); s.Region != "us-east-1" {
		t.Errorf("saved after no: %+v", s)
	}

	// a product ARN of its own is saved and offered
	vendor := "arn:aws:securityhub:us-east-1:999999999999:product/vendor/x"
	if r = run(true, "n\n\n\n"+vendor+"\n"); r.code != exitOK || !strings.Contains(r.stdout, vendor) || saved().Product != vendor {
		t.Errorf("own product: exit %d\n%s", r.code, r.stderr)
	}
	if r = run(true, "n\n\n\n\n"); r.code != exitOK || !strings.Contains(r.stdout, vendor) {
		t.Errorf("own product kept on Enter: exit %d\n%s", r.code, r.stderr)
	}

	// no terminal: the saved target, nothing asked
	r = run(false, "")
	if r.code != exitOK || !strings.Contains(r.stdout, vendor) || strings.Contains(r.stderr, "Export with these?") {
		t.Errorf("no terminal: exit %d\n%s", r.code, r.stderr)
	}

	// flags: nothing asked
	r = run(true, "", "--aws-account-id", "123456789012", "--aws-region", "eu-west-1", "--aws-product-arn", own("eu-west-1"))
	if r.code != exitOK || !strings.Contains(r.stdout, own("eu-west-1")) || strings.Contains(r.stderr, "Export with these?") {
		t.Errorf("all flags: exit %d\n%s", r.code, r.stderr)
	}

	// nothing saved and no answers: three tries, then a usage error
	os.Remove(file)
	r = run(true, "")
	if r.code != exitUsage || !strings.Contains(r.stderr, "no AWS account given") || exists(file) {
		t.Errorf("no answers: exit %d\n%s", r.code, r.stderr)
	}
	// and without a terminal, as before
	if r = run(false, ""); r.code != exitUsage || !strings.Contains(r.stderr, "KUBESEEK_AWS_ACCOUNT_ID") {
		t.Errorf("no terminal, nothing saved: exit %d\n%s", r.code, r.stderr)
	}
}

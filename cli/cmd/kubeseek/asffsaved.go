package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Where ASFF findings go is asked once and kept. report --format asff
// takes the AWS account, region and Security Hub product ARN from the
// flags, then the environment (asffEnv), then the saved file. At a
// terminal: when something is missing kubeseek asks for it and saves the
// answers; when the values did not all come from flags it shows them and
// asks whether they are right, and a no asks again and saves the new ones.
// Without a terminal nothing is asked: the saved values are used as they
// are, and a missing value is a usage error as before.
//
// The file is <config dir>/kubeseek/asff.json (os.UserConfigDir, or
// KUBESEEK_CONFIG_DIR), 0600: account and region, and the product ARN only
// when it is not the account's own default (that one follows the region).

func init() {
	for k, v := range asffSavedMessages {
		messages[k] = v
	}
}

var asffSavedMessages = map[string][2]string{
	"asff_target":    {"ASFF findings go to:", "ASFF 결과를 넣을 곳:"},
	"asff_account":   {"AWS account", "AWS 계정"},
	"asff_region":    {"Region", "리전"},
	"asff_product":   {"Product ARN", "제품 ARN"},
	"q_asff_ok":      {"Export with these?", "이대로 내보낼까요?"},
	"asff_need":      {"ASFF needs the AWS account and region the findings belong to. The answers are saved; next time kubeseek only asks whether they are still right.", "ASFF로 내보내려면 결과가 속할 AWS 계정과 리전이 필요합니다. 입력한 값은 저장해 두고, 다음부터는 맞는지만 묻습니다."},
	"q_aws_account":  {"AWS account id (12 digits)%s:", "AWS 계정 ID(12자리)%s:"},
	"q_aws_region":   {"AWS region (e.g. ap-northeast-2)%s:", "AWS 리전(예: ap-northeast-2)%s:"},
	"q_aws_product":  {"Security Hub product ARN (Enter: %s):", "Security Hub 제품 ARN(Enter: %s):"},
	"asff_keep":      {" [Enter: %s]", " [Enter: %s]"},
	"e_asff_answer":  {"%q is not a valid %s", "%q은(는) 올바른 %s가 아닙니다"},
	"e_asff_none":    {"no %s given", "%s를 받지 못했습니다"},
	"asff_saved":     {"Saved to %s (next time kubeseek only asks whether it is right).", "%s에 저장했습니다(다음부터는 맞는지만 묻습니다)."},
	"w_asff_save":    {"could not save the AWS values: %v", "AWS 값을 저장하지 못했습니다: %v"},
	"w_asff_corrupt": {"%s is not readable, ignored: %v", "%s를 읽을 수 없어 무시합니다: %v"},
}

// asffFile is the saved target.
func (a *app) asffFile() (string, error) {
	dir := a.getenv("KUBESEEK_CONFIG_DIR")
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "kubeseek")
	}
	return filepath.Join(dir, "asff.json"), nil
}

type asffSaved struct {
	Account string `json:"account_id"`
	Region  string `json:"region"`
	Product string `json:"product_arn,omitempty"`
}

// loadASFF reads the saved target; none is an empty target. A broken file
// is reported and ignored.
func (a *app) loadASFF() asffTarget {
	path, err := a.asffFile()
	if err != nil {
		return asffTarget{}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return asffTarget{}
	}
	var s asffSaved
	if err := json.Unmarshal(b, &s); err != nil {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_asff_corrupt", path, err))
		return asffTarget{}
	}
	return asffTarget{s.Account, s.Region, s.Product}
}

// saveASFF writes the target, without the product when it is the
// account's own.
func (a *app) saveASFF(t asffTarget) (string, error) {
	path, err := a.asffFile()
	if err != nil {
		return "", err
	}
	s := asffSaved{Account: t.account, Region: t.region}
	if t.product != t.ownProduct() {
		s.Product = t.product
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	return path, writeAtomic(path, append(b, '\n'))
}

// resolveASFF is the target report --format asff exports to (see above).
func (a *app) resolveASFF(flags asffTarget) (asffTarget, error) {
	t := a.asffEnvOnly(flags).or(a.loadASFF()).withOwnProduct()
	if !a.interactive() {
		return t, a.checkASFF(t)
	}
	p := a.prompter() // one reader for every answer
	if a.checkASFF(t) == nil {
		// all from flags: nothing to confirm
		if flags.account != "" && flags.region != "" && (flags.product != "" || t.product == t.ownProduct()) {
			return t, nil
		}
		fmt.Fprintln(a.stderr, a.t("asff_target"))
		tb := &table{}
		tb.add(a.t("asff_account"), t.account)
		tb.add(a.t("asff_region"), t.region)
		tb.add(a.t("asff_product"), t.product)
		tb.print(a.stderr, "  ")
		if p.yes(a.t("q_asff_ok"), true) {
			return t, nil
		}
		if a.ctx.Err() != nil {
			return t, runtimeErr(errors.New(a.t("e_interrupted")))
		}
	} else {
		fmt.Fprintln(a.stderr, a.t("asff_need"))
	}
	t, err := a.askASFF(p, t)
	if err != nil {
		return t, err
	}
	if path, err := a.saveASFF(t); err != nil {
		fmt.Fprintln(a.stderr, a.e(cYellow, a.t("warning")+":")+" "+a.tf("w_asff_save", err))
	} else {
		fmt.Fprintln(a.stderr, a.tf("asff_saved", path))
	}
	return t, nil
}

// askASFF asks for the account, the region and the product ARN, offering
// the current values; three wrong answers to one question are a usage
// error.
func (a *app) askASFF(p *prompter, cur asffTarget) (asffTarget, error) {
	keep := func(v string) string {
		if v == "" {
			return ""
		}
		return a.tf("asff_keep", v)
	}
	ask := func(q, def, what string, ok func(string) bool) (string, error) {
		for range 3 {
			ans := p.ask(q, def)
			if a.ctx.Err() != nil {
				fmt.Fprintln(a.stderr)
				return "", runtimeErr(errors.New(a.t("e_interrupted")))
			}
			if ok(ans) {
				return ans, nil
			}
			if ans == "" {
				fmt.Fprintln(a.stderr, a.tf("e_asff_none", what))
			} else {
				fmt.Fprintln(a.stderr, a.tf("e_asff_answer", ans, what))
			}
		}
		return "", withHints(usageErr(errors.New(a.tf("e_asff_none", what))), a.hint("h_asff"), a.hint("h_asff_env"))
	}
	var t asffTarget
	var err error
	if t.account, err = ask(a.tf("q_aws_account", keep(cur.account)), cur.account, a.t("asff_account"), awsAccountRE.MatchString); err != nil {
		return cur, err
	}
	region := cur.region
	if region == "" {
		region = a.getenv("AWS_REGION")
	}
	if t.region, err = ask(a.tf("q_aws_region", keep(region)), region, a.t("asff_region"), awsRegionRE.MatchString); err != nil {
		return cur, err
	}
	product := t.ownProduct()
	if cur.product != "" && cur.product != cur.ownProduct() {
		product = cur.product // one of its own, kept unless changed
	}
	if t.product, err = ask(a.tf("q_aws_product", product), product, a.t("asff_product"), productArnRE.MatchString); err != nil {
		return cur, err
	}
	return t, nil
}

// Command kubeseek-collector reads a cluster through the Kubernetes API
// (GET only) and writes the scenario engine's input documents.
//
//	kubeseek-collector collect --out snapshot.json --supplement-out supplement.json
//	    [--kubeconfig FILE] [--context NAME] [--timeout 60s] [--page-size 500]
//	    [--allow-insecure-tls]
//	kubeseek-collector target [--kubeconfig FILE] [--context NAME]
//	kubeseek-collector check [--kubeconfig FILE] [--context NAME] [--timeout 10s]
//
// collect prints a one-line JSON summary on stdout; target prints the
// context and API server it would read and what its credential says of
// itself (kind, identity, expiry; never its value), without sending a
// request; check adds whether the API server answers and which kinds a
// collection reads may be listed (GET only, one object each). In a
// KubeSeek Pod, KUBESEEK_SELF_NAMESPACE and KUBESEEK_SELF_SERVICE_ACCOUNT
// name the identity it runs as (snapshot collector.self). The
// kubeseek CLI runs this command as a process.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/collector/internal/collect"
	"github.com/kubeseek-project/kubeseek/collector/internal/kubeapi"
	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

const usage = `usage:
  kubeseek-collector collect --out SNAPSHOT --supplement-out SUPPLEMENT
      [--kubeconfig FILE] [--context NAME] [--timeout DURATION] [--page-size N]
      [--allow-insecure-tls] [--progress-json] [--exclude-self] [--namespaces NS,...]
  kubeseek-collector collect-aws --snapshot SNAPSHOT --out AWS_SUPPLEMENT
      [--aws-cluster NAME] [--aws-region REGION] [--aws-profile PROFILE]
      [--aws-input-dir DIR] [--expected-endpoint URL]
      [--kubeconfig FILE] [--context NAME] [--timeout DURATION]
  kubeseek-collector target [--kubeconfig FILE] [--context NAME] [--allow-insecure-tls]
  kubeseek-collector check [--kubeconfig FILE] [--context NAME] [--allow-insecure-tls] [--timeout DURATION]`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil))
}

// options are the flags of both commands.
type options struct {
	out, supplementOut  string
	kubeconfig, context string
	timeout             time.Duration // one API request
	pageSize            int
	allowInsecureTLS    bool
	progressJSON        bool // one JSON line per collection on stderr
	excludeSelf         bool // drop KubeSeek's own objects (needs the self env)
	namespaces          string
}

func (o *options) register(fs *flag.FlagSet, withOutputs bool) {
	if withOutputs {
		fs.StringVar(&o.out, "out", "", "snapshot output file")
		fs.StringVar(&o.supplementOut, "supplement-out", "", "supplement output file")
		fs.DurationVar(&o.timeout, "timeout", 60*time.Second, "timeout of one API request")
		fs.IntVar(&o.pageSize, "page-size", 500, "objects per LIST page")
		fs.BoolVar(&o.progressJSON, "progress-json", false,
			`write {"phase":"collecting","done","total","kind","objects"} on stderr before each collection and {"phase":"collected",...} at the end`)
		fs.BoolVar(&o.excludeSelf, "exclude-self", false,
			"leave out KubeSeek's own ServiceAccount, the Pods, Jobs and CronJobs running as it and the bindings granting it alone (needs "+envSelfNamespace+" and "+envSelfServiceAccount+"; default: keep and mark them)")
		fs.StringVar(&o.namespaces, "namespaces", "",
			"comma-separated namespaces to read a kind in when the credential may not list it cluster-wide and may not list Namespaces (default: the context's namespace)")
	}
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig file (default: KUBECONFIG, else the Pod's service account in a Pod, else ~/.kube/config)")
	fs.StringVar(&o.context, "context", "", "kubeconfig context (default: current-context)")
	fs.BoolVar(&o.allowInsecureTLS, "allow-insecure-tls", false, "accept a context that disables server certificate verification")
}

func (o *options) validate() error {
	if o.pageSize < 1 || o.pageSize > 5000 {
		return errors.New("--page-size must be within 1..5000")
	}
	if o.timeout < time.Second {
		return errors.New("--timeout must be at least 1s")
	}
	if _, err := namespaceList(o.namespaces); err != nil {
		return err
	}
	return nil
}

// namespaceList splits --namespaces; every entry must be a namespace name
// (a DNS label).
func namespaceList(s string) ([]string, error) {
	var out []string
	for _, n := range strings.Split(s, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if !dnsLabel.MatchString(n) {
			return nil, fmt.Errorf("--namespaces: %q is not a namespace name", n)
		}
		out = append(out, n)
	}
	return out, nil
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func (o *options) client() (*kubeapi.Client, error) {
	return kubeapi.New(kubeapi.Options{Kubeconfig: o.kubeconfig, Context: o.context, Timeout: o.timeout, AllowInsecureTLS: o.allowInsecureTLS})
}

// run executes the command. getter replaces the API client in tests.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, getter collect.Getter) int {
	if len(args) > 0 && args[0] == "collect-aws" {
		return runCollectAWS(ctx, args[1:], stdout, stderr, nil)
	}
	if len(args) == 0 || (args[0] != "collect" && args[0] != "target" && args[0] != "check") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	o := &options{}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	o.register(fs, args[0] == "collect")
	if args[0] == "check" {
		fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "timeout of one API request")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "target":
		return target(o, stdout, stderr)
	case "check":
		return check(ctx, o, stdout, stderr, getter)
	}
	if o.out == "" || o.supplementOut == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err := o.validate(); err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
		return 2
	}
	if same(o.out, o.supplementOut) {
		fmt.Fprintln(stderr, "kubeseek-collector: --out and --supplement-out must differ")
		return 2
	}
	apiServer, contextNamespace := "", ""
	if getter == nil {
		c, err := o.client()
		if err != nil {
			fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
			return 1
		}
		getter = c
		apiServer, contextNamespace = c.EKSHint().Server, c.Namespace()
	}
	self, err := selfFromEnv(os.Getenv)
	if err == nil && o.excludeSelf {
		if self == nil {
			err = fmt.Errorf("--exclude-self needs %s and %s (set in a KubeSeek Pod)", envSelfNamespace, envSelfServiceAccount)
		} else {
			self.Exclude = true
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
		return 2
	}
	namespaces, _ := namespaceList(o.namespaces) // validated above
	opts := collect.Options{PageSize: o.pageSize, Self: self, APIServer: apiServer, Namespaces: namespaces, ContextNamespace: contextNamespace}
	if o.progressJSON {
		opts.Progress = func(p collect.Progress) {
			phase := "collecting"
			if p.Kind == "" {
				phase = "collected"
			}
			ev := map[string]any{"phase": phase, "done": p.Done, "total": p.Total, "kind": p.Kind, "objects": p.Objects}
			if p.Namespace != "" {
				ev["namespace"] = p.Namespace // a kind read namespace by namespace
			}
			b, _ := json.Marshal(ev)
			fmt.Fprintln(stderr, string(b))
		}
	}
	res, err := collect.Collect(ctx, getter, opts)
	if err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: collection failed: %v\n", err)
		return 1
	}
	for _, w := range []struct {
		path string
		doc  map[string]any
	}{{o.out, res.Snapshot}, {o.supplementOut, res.Supplement}} {
		if err := writeDoc(w.path, w.doc); err != nil {
			fmt.Fprintf(stderr, "kubeseek-collector: write %s: %v\n", w.path, err)
			return 1
		}
	}
	summary, _ := json.Marshal(map[string]any{
		"snapshot": o.out, "supplement": o.supplementOut, "cluster_id": res.ClusterID,
		"collections_complete": res.Complete, "collections_incomplete": res.Incomplete,
		"collections_partial": res.Partial,
	})
	fmt.Fprintln(stdout, string(summary))
	return 0
}

// Environment of a KubeSeek Pod (downward API in deploy/run): the namespace
// and ServiceAccount the collector itself runs as.
const (
	envSelfNamespace      = "KUBESEEK_SELF_NAMESPACE"
	envSelfServiceAccount = "KUBESEEK_SELF_SERVICE_ACCOUNT"
)

// selfFromEnv is the identity KubeSeek runs as, or nil when neither
// variable is set. One without the other is an error: the identity is
// never completed by guessing.
func selfFromEnv(getenv func(string) string) (*collect.Self, error) {
	ns, sa := getenv(envSelfNamespace), getenv(envSelfServiceAccount)
	switch {
	case ns == "" && sa == "":
		return nil, nil
	case ns == "" || sa == "":
		return nil, fmt.Errorf("set both %s and %s, or neither", envSelfNamespace, envSelfServiceAccount)
	}
	return &collect.Self{Namespace: ns, ServiceAccount: sa}, nil
}

// target prints the context ("in-cluster" for the Pod's own service
// account) and API server it would read. It sends no request: kubeseek
// shows it before collecting.
func target(o *options, stdout, stderr io.Writer) int {
	o.timeout = time.Second
	c, err := o.client()
	if err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
		return 1
	}
	out, err := json.Marshal(targetOf(c))
	if err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

// targetDoc is what target prints: the context, the server, the EKS hints
// and the credential.
type targetDoc struct {
	kubeapi.EKSHint
	Credential kubeapi.Credential `json:"credential"`
}

func targetOf(c *kubeapi.Client) targetDoc {
	return targetDoc{EKSHint: c.EKSHint(), Credential: c.Credential()}
}

// check prints the target and what collect.Check found. It fails (1) only
// when the kubeconfig cannot be read: a server that does not answer or a
// missing right is the report.
func check(ctx context.Context, o *options, stdout, stderr io.Writer, getter collect.Getter) int {
	if o.timeout < time.Second {
		fmt.Fprintln(stderr, "kubeseek-collector: --timeout must be at least 1s")
		return 2
	}
	var doc struct {
		targetDoc
		collect.CheckResult
	}
	if getter == nil {
		c, err := o.client()
		if err != nil {
			fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
			return 1
		}
		doc.targetDoc, getter = targetOf(c), c
	}
	doc.CheckResult = collect.Check(ctx, getter)
	out, err := json.Marshal(doc)
	if err != nil {
		fmt.Fprintf(stderr, "kubeseek-collector: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}

// writeDoc writes the canonical document through a temporary file, so a
// failed run never leaves a truncated input behind (mode 0600).
func writeDoc(path string, doc map[string]any) error {
	b, err := wire.Canonical(doc)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kubeseek-collector-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

func same(a, b string) bool {
	x, err1 := filepath.Abs(a)
	y, err2 := filepath.Abs(b)
	return err1 == nil && err2 == nil && x == y
}

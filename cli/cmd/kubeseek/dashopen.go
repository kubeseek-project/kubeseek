package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// The dashboard from the first screen: the port forward runs behind the
// screen, the browser opens once it listens, and it stops when the screen
// ends. (kubeseek dashboard, for scripts, prints the address and waits.)

func init() {
	for k, v := range dashOpenMessages {
		messages[k] = v
	}
}

var dashOpenMessages = map[string][2]string{
	"dash_opened":     {"The dashboard is open in the browser: %s · the forward ends when KubeSeek quits", "브라우저로 대시보드를 열었습니다: %s · KubeSeek을 끝내면 연결도 끊깁니다"},
	"dash_open_self":  {"Could not open a browser: open %s yourself · the forward ends when KubeSeek quits", "브라우저를 열지 못했습니다. %s를 직접 여세요 · KubeSeek을 끝내면 연결도 끊깁니다"},
	"e_dash_ended":    {"the port forward ended: %s", "포트 포워딩이 끊겼습니다: %s"},
	"e_dash_slow":     {"the port forward was not ready in 20 seconds", "포트 포워딩이 20초 안에 준비되지 않았습니다"},
	"serve_opened":    {"The dashboard on this computer is open in the browser: %s · the server stops when KubeSeek quits", "이 컴퓨터에서 띄운 대시보드를 브라우저로 열었습니다: %s · KubeSeek을 끝내면 서버도 꺼집니다"},
	"serve_open_self": {"Could not open a browser: open %s yourself · the server stops when KubeSeek quits", "브라우저를 열지 못했습니다. %s를 직접 여세요 · KubeSeek을 끝내면 서버도 꺼집니다"},
	"e_serve_ended":   {"the server ended: %s", "서버가 멈췄습니다: %s"},
	"e_serve_slow":    {"the server did not listen in 30 seconds", "서버가 30초 안에 뜨지 않았습니다"},
}

// openURL opens an address in the browser (tests replace it).
var openURL = openFile

// dashForward is the forward the first screen started.
type dashForward struct {
	url  string
	done chan struct{}
	stop context.CancelFunc
}

// openDashboard forwards a port to the cluster's dashboard (once) and opens
// it in the browser.
func (a *app) openDashboard(file, kctx string) (string, error) {
	if f := a.dashFwd; f != nil {
		select {
		case <-f.done:
			a.dashFwd = nil
		default:
			return a.showDashboard(f.url), nil
		}
	}
	ctx, stop := context.WithCancel(a.ctx)
	var out lockedBuffer
	q := &app{lang: a.lang, ctx: ctx, stdout: &out, stderr: &out, stdin: strings.NewReader(""), getenv: a.getenv, now: a.now,
		toolEnv: a.toolEnv, dir: a.dir}
	fail := func(err error) (string, error) { stop(); return "", err }
	k, err := q.newKube(file, kctx)
	if err != nil {
		return fail(err)
	}
	o, err := k.out("-n", installNamespace, "get", "deployment", dashboardDeployment, "--ignore-not-found", "-o", "name")
	switch {
	case err != nil:
		return fail(errors.New(a.tf("e_dash_cluster", firstLine(err.Error()))))
	case strings.TrimSpace(o) == "":
		return fail(errors.New(a.tf("e_no_dashboard", installNamespace, dashboardDeployment)))
	}
	port := dashPort(dashboardPort)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	fwd := k.cmd(nil, "-n", installNamespace, "port-forward", "--address", "127.0.0.1",
		"svc/"+dashboardService, fmt.Sprintf("%d:%d", port, dashboardPort))
	fwd.Stdout, fwd.Stderr = &out, &out
	if err := fwd.Start(); err != nil {
		return fail(err)
	}
	done := make(chan struct{})
	go func() { fwd.Wait(); close(done) }()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		select {
		case <-done:
			return fail(errors.New(a.tf("e_dash_ended", lastLine(out.String()))))
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
			c.Close()
			break
		}
		if time.Now().After(end) {
			stop()
			<-done
			return "", errors.New(a.t("e_dash_slow"))
		}
	}
	a.dashFwd = &dashForward{url: "http://" + addr, done: done, stop: stop}
	return a.showDashboard(a.dashFwd.url), nil
}

func (a *app) showDashboard(url string) string {
	if err := openURL(url); err != nil {
		return a.tf("dash_open_self", url)
	}
	return a.tf("dash_opened", url)
}

// stopDashboard ends the forward and the server the first screen started.
func (a *app) stopDashboard() {
	for _, f := range []**dashForward{&a.dashFwd, &a.serveFwd} {
		if *f != nil {
			(*f).stop()
			<-(*f).done
			*f = nil
		}
	}
}

var reURL = regexp.MustCompile(`http://[0-9A-Za-z.\-\[\]:]+`)

// openLocalServer runs kubeseek serve behind the screen (once) and opens
// the address it prints once it listens.
func (a *app) openLocalServer(args []string) (string, error) {
	show := func(url string) string {
		if err := openURL(url); err != nil {
			return a.tf("serve_open_self", url)
		}
		return a.tf("serve_opened", url)
	}
	if f := a.serveFwd; f != nil {
		select {
		case <-f.done:
			a.serveFwd = nil
		default:
			return show(f.url), nil
		}
	}
	ctx, stop := context.WithCancel(a.ctx)
	var out lockedBuffer
	q := &app{lang: a.lang, ctx: ctx, stdout: &out, stderr: &out, stdin: strings.NewReader(""), getenv: a.getenv, now: a.now,
		toolEnv: a.toolEnv, dir: a.dir}
	// while serve puts scan results into the dashboard, the wait for its
	// address does not run out
	var importing atomic.Bool
	q.onImport = importing.Store
	done := make(chan struct{})
	go func() { q.run(append([]string{"serve"}, args...)); close(done) }()
	var url string
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if importing.Load() {
			end = time.Now().Add(30 * time.Second)
		}
		select {
		case <-done:
			stop()
			return "", errors.New(a.tf("e_serve_ended", lastLine(out.String())))
		default:
		}
		if url = reURL.FindString(ansi.Strip(out.String())); url != "" {
			if c, err := net.DialTimeout("tcp", strings.TrimPrefix(url, "http://"), 300*time.Millisecond); err == nil {
				c.Close()
				break
			}
		}
		if time.Now().After(end) {
			stop()
			<-done
			return "", errors.New(a.t("e_serve_slow"))
		}
	}
	a.serveFwd = &dashForward{url: url, done: done, stop: stop}
	return show(url), nil
}

// scanResults is the result screen of the scan a run screen made.
func (a *app) scanResults(q *app, code int) *xPage {
	if code != exitOK || q.lastDir == "" {
		return nil
	}
	p, err := a.resultScreen(q.lastDir)
	if err != nil {
		return nil
	}
	return p
}

// dashPort is port when nothing listens on it here, else one that is free.
func dashPort(port int) int {
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
		l.Close()
		return port
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return port
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

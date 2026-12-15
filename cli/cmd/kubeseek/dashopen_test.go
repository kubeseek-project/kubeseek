package main

import (
	"strings"
	"testing"
)

// TestDashboardFromScreen: the first screen's dashboard forwards a port
// behind the screen, opens the browser once it listens and again without
// a second forward; the forward ends with the screen. One that ends at
// once says so.
func TestDashboardFromScreen(t *testing.T) {
	var opened []string
	old := openURL
	openURL = func(u string) error { opened = append(opened, u); return nil }
	defer func() { openURL = old }()

	a, log := homeApp(t, "fwdhold")
	msg, err := a.openDashboard("", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(opened) != 1 || !strings.HasPrefix(opened[0], "http://127.0.0.1:") || !strings.Contains(msg, "대시보드를 열었습니다: "+opened[0]) {
		t.Errorf("not opened: %q %v", msg, opened)
	}
	if _, err := a.openDashboard("", "prod"); err != nil || len(opened) != 2 || opened[1] != opened[0] {
		t.Errorf("again: %v %v", err, opened)
	}
	if pf := callsOf(kubectlLog(t, log), "port-forward"); len(pf) != 1 || !strings.Contains(strings.Join(pf[0].Args, " "), "--context prod -n kubeseek port-forward --address 127.0.0.1 svc/kubeseek-dashboard") {
		t.Errorf("port-forward: %v", pf)
	}
	f := a.dashFwd
	a.stopDashboard()
	select {
	case <-f.done:
	default:
		t.Error("the forward goes on after the screen")
	}

	b, _ := homeApp(t, "fwdfail")
	if _, err := b.openDashboard("", ""); err == nil || !strings.Contains(err.Error(), "포트 포워딩이 끊겼습니다: Unable to listen on port 8080") || b.dashFwd != nil {
		t.Errorf("a forward that ends: %v", err)
	}
	c, _ := homeApp(t, "nodash")
	if _, err := c.openDashboard("", ""); err == nil || !strings.Contains(err.Error(), "대시보드가 없습니다") {
		t.Errorf("no dashboard: %v", err)
	}
}

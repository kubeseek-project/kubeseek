package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// kubectlLog reads the calls the fake kubectl wrote to log.
func kubectlLog(t *testing.T, log string) []kubectlCall {
	t.Helper()
	var calls []kubectlCall
	f, err := os.Open(log)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<22)
	for sc.Scan() {
		var c kubectlCall
		if json.Unmarshal(sc.Bytes(), &c) == nil {
			calls = append(calls, c)
		}
	}
	return calls
}

// settingsApp is homeApp at a terminal in Seoul time that answers yes.
func settingsApp(t *testing.T, mode string) (*app, string) {
	a, log := homeApp(t, mode)
	a.now = func() time.Time { return time.Date(2026, 12, 8, 10, 0, 0, 0, time.FixedZone("KST", 9*3600)) }
	a.in, a.tty = true, true
	a.stdin = strings.NewReader("y\n")
	return a, log
}

// TestSettingsScreen: the settings of the install grouped, with what each
// does and the schedule in this computer's time; a weekly time here
// becomes a UTC cron that `kubeseek settings` applies; another StorageClass
// asks before the volumes are made again.
func TestSettingsScreen(t *testing.T) {
	a, log := settingsApp(t, "set-full")
	m := newExplorer(a, a.settingsPage(&homeState{}, &settingsState{}), false)
	m.w, m.h = 130, 40
	if v := m.render(); !strings.Contains(v, "설치 정보를 읽는 중") {
		t.Errorf("before the read:\n%s", v)
	}
	settle(m, m.Init())
	v := oneSpace(m.render())
	for _, w := range []string{"인클러스터 설정", "정기 스캔", "> 스캔 시각 매일 12:00 (UTC+09:00) 클러스터에 저장된 값: 0 3 * * * (UTC)",
		"이미지 k:1", "권한", "Secret 목록 권한 켬 끄면 경로 대부분이 판단 불가", "대시보드", "고급",
		"노드 고정 workload=security Pod를 띄울 노드 제한", "StorageClass", "매일·매주·몇 시간마다"} {
		if !strings.Contains(v, w) {
			t.Errorf("lacks %q:\n%s", w, m.render())
		}
	}

	// weekly, Monday 08:00 here: Sunday 23:00 UTC
	press(m, "enter")
	if v := m.render(); !strings.Contains(v, "지금: 매일 12:00 (UTC+09:00)") || !strings.Contains(v, "이 컴퓨터 시간대: UTC+09:00") {
		t.Errorf("the schedule page:\n%s", v)
	}
	press(m, "down", "enter", "enter")
	if v := m.render(); !strings.Contains(v, "시각 (HH:MM, UTC+09:00)") {
		t.Fatalf("no time question:\n%s", v)
	}
	press(m, "ctrl+u", "2", "5", ":", "0", "0", "enter")
	if v := m.render(); !strings.Contains(v, "HH:MM으로") {
		t.Errorf("25:00 taken:\n%s", v)
	}
	m.page().input.value = "08:00"
	if press(m, "enter") || m.run != nil {
		t.Fatal("the change leaves the screen")
	}
	v = oneSpace(m.render())
	for _, w := range []string{"설정 바꾸기", "바꿀 설정:", "0 3 * * *", "→ 0 23 * * 0", "매주 월요일 08:00 (UTC+09:00)", "> 적용", "취소",
		"같은 명령: kubeseek settings --schedule \"0 23 * * 0\" --yes"} {
		if !strings.Contains(v, w) {
			t.Errorf("the confirmation lacks %q:\n%s", w, m.render())
		}
	}
	if n := len(callsOf(kubectlLog(t, log), "apply")); n != 0 {
		t.Fatalf("applied before the confirmation: %d", n)
	}
	press(m, "enter")
	if v := m.render(); m.page().anchor != settingsAnchor || !strings.Contains(v, "설정을 바꿨습니다") {
		t.Errorf("not back on the settings after the change:\n%s", v)
	}
	applied := false
	for _, c := range callsOf(kubectlLog(t, log), "apply") {
		applied = applied || strings.Contains(c.Stdin, `schedule: "0 23 * * 0"`) || strings.Contains(c.Stdin, "schedule: 0 23 * * 0")
	}
	if !applied {
		t.Errorf("Monday 08:00 KST not applied as 0 23 * * 0: %v", kubectlLog(t, log))
	}

	// another StorageClass: from the cluster's list, asked about first
	a, _ = settingsApp(t, "set-full")
	m = newExplorer(a, a.settingsPage(&homeState{}, &settingsState{}), false)
	m.w, m.h = 130, 40
	settle(m, m.Init())
	press(m, "end", "enter")
	v = oneSpace(m.render())
	if !strings.Contains(v, "local-path rancher.io/local-path 클러스터 기본 지금") || !strings.Contains(v, "gp3 ebs.csi.aws.com") {
		t.Fatalf("the classes:\n%s", m.render())
	}
	press(m, "down", "enter")
	if v := m.render(); !strings.Contains(v, "지웠다 다시 만듭니다") || !strings.Contains(v, "> 취소") || !strings.Contains(v, "적용") {
		t.Errorf("no question before the volumes go:\n%s", v)
	}
	press(m, "enter")
	if v := m.render(); !strings.Contains(v, "볼륨의 StorageClass") {
		t.Errorf("cancel does not go back:\n%s", v)
	}
}

// TestSettingsScreenAgentless: the agentless settings from the admin's
// side; the group is checked as it is typed in.
func TestSettingsScreenAgentless(t *testing.T) {
	a, _ := settingsApp(t, "set-agentless")
	m := newExplorer(a, a.settingsPage(&homeState{}, &settingsState{agentless: true}), false)
	m.w, m.h = 130, 40
	settle(m, m.Init())
	v := oneSpace(m.render())
	for _, w := range []string{"에이전트리스 설정", "관리자 kubeconfig", "클러스터 밖에서 스캔하도록 준 읽기 전용 권한",
		"권한 받는 대상", "> 그룹 sec-readers", "서비스 계정 kubeseek/kubeseek-reader", "Secret 목록 권한 켬",
		"스캔용 kubeconfig", "새로 받기", "에이전트리스 권한 지우기"} {
		if !strings.Contains(v, w) {
			t.Errorf("lacks %q:\n%s", w, m.render())
		}
	}
	press(m, "enter")
	if v := m.render(); !strings.Contains(v, "sec-readers에 넣어 둔 사용자·역할은 읽기 권한을 잃습니다") || !strings.Contains(v, "--kubernetes-groups NAME") {
		t.Errorf("the group page:\n%s", v)
	}
	m.page().input.value = "system:x"
	press(m, "enter")
	if v := m.render(); m.run != nil || !strings.Contains(v, "system:") {
		t.Errorf("a reserved group taken:\n%s", v)
	}
}

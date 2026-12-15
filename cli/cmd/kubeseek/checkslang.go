package main

// The posture check messages (cli-design 3-12, 9). Check titles,
// descriptions, remediation, group names, reasons and control titles are
// in checks.json in both languages: they are not here.

func init() {
	for k, v := range checkMessages {
		messages[k] = v
	}
	for k, v := range map[string]string{
		"f_fail_on_checks": "LEVEL", "f_checks_result": "RESULT", "f_checks_group": "GROUP", "f_checks_level": "LEVEL",
		"f_checks_namespace": "NAMESPACE", "f_checks_severity": "LEVEL", "f_checks_framework": "ID", "f_format_checks": "text|json|csv|ocsf|asff",
		"f_custom_checks": "PATH",
	} {
		ownArgs[k] = v
	}
}

var checkMessages = map[string][2]string{
	// command
	"checks_short": {"Show the posture checks of a scan result (nothing is recomputed)", "스캔 결과의 설정 점검 보기 (다시 계산하지 않음)"},
	"checks_long": {"Show the posture checks of saved results: the failing and undetermined checks by default, one check's details with an ID, a framework's controls with --framework.\n\n" +
		"Reads DIR/checks.json, which scan writes next to report.json. Without DIR: the results of the last scan in this kubeseek session, else the newest in " + resultsBase + ". " +
		"With one argument, a directory of that name wins over a check id. The engine judges the checks; kubeseek counts and shows them. Related references are not a compliance verdict.",
		"저장한 결과의 설정 점검을 보여 줍니다. 기본은 취약·판단 불가 점검 목록이고, ID를 주면 그 점검의 상세, --framework를 주면 기준 통제 항목별 결과입니다.\n\n" +
			"scan이 report.json 옆에 쓰는 DIR/checks.json을 읽습니다. DIR이 없으면 이 kubeseek 세션에서 마지막으로 한 scan의 결과를, 없으면 " + resultsBase + "에서 가장 최근 결과를 읽습니다. " +
			"인자가 하나면 그 이름의 디렉터리가 점검 ID보다 먼저입니다. 판정은 엔진이 하고 kubeseek는 세어 보여 줄 뿐입니다. 관련 근거는 준수 판정이 아닙니다."},
	"ex_checks": {"  # Failing and undetermined checks of the last scan\n  kubeseek checks\n\n  # One check\n  kubeseek checks out/prod pod.privileged\n\n  # RBAC checks of one namespace, every result\n  kubeseek checks out/prod --group rbac -n shop --result all\n\n  # ISMS-P controls (a reference, not a certification)\n  kubeseek checks out/prod --framework isms-p\n\n  # Every check and object as CSV\n  kubeseek checks out/prod --result all --format csv -o checks.csv\n\n  # Findings for AWS Security Hub, passing ones too (they resolve the findings fixed since)\n  kubeseek checks out/prod --result all --format asff -o checks-asff.json\n\n  # Add the checks to a result made before them\n  kubeseek checks out/old --run",
		"  # 마지막 scan의 취약·판단 불가 점검\n  kubeseek checks\n\n  # 점검 하나\n  kubeseek checks out/prod pod.privileged\n\n  # 네임스페이스 하나의 RBAC 점검, 모든 결과\n  kubeseek checks out/prod --group rbac -n shop --result all\n\n  # ISMS-P 통제 항목 (참고이며 인증이 아님)\n  kubeseek checks out/prod --framework isms-p\n\n  # 모든 점검과 객체를 CSV로\n  kubeseek checks out/prod --result all --format csv -o checks.csv\n\n  # AWS Security Hub용 결과, 양호도 포함 (그사이 고친 결과를 해결로 바꿈)\n  kubeseek checks out/prod --result all --format asff -o checks-asff.json\n\n  # 점검 전에 만든 결과에 점검 더하기\n  kubeseek checks out/old --run"},
	"shell_checks": {"Posture checks of the last scan", "마지막 스캔의 설정 점검"},

	// flags
	"f_no_checks":            {"do not run the posture checks (checks.json)", "설정 점검(checks.json)을 하지 않음"},
	"f_fail_on_checks":       {"exit 1 when a check of this severity or higher fails (high, medium, low)", "이 등급 이상의 점검에 취약이 있으면 exit 1 (high, medium, low)"},
	"f_checks_result":        {"results to list: fail, unknown, pass, na, accepted, all (default fail,unknown)", "보일 결과: fail, unknown, pass, na, accepted, all (기본 fail,unknown)"},
	"f_checks_group":         {"check groups to list (pod-security, rbac, network, ...)", "보일 점검 묶음(pod-security, rbac, network 등)"},
	"f_checks_level":         {"Pod Security Standards level: baseline, restricted (other checks are left out)", "PSS 수준: baseline, restricted (PSS가 아닌 점검은 빠짐)"},
	"f_checks_namespace":     {"count the objects of this namespace only", "이 네임스페이스의 객체만 세기"},
	"f_checks_severity":      {"severities to list: high, medium, low", "보일 등급: high, medium, low"},
	"f_checks_framework":     {"show a framework's controls: isms-p, nist-800-53 (a reference, not a compliance verdict)", "기준 통제 항목 보기: isms-p, nist-800-53 (참고이며 준수 판정이 아님)"},
	"f_format_checks":        {"output format: text, json (checks.json as it is), csv (one row per check and object), ocsf or asff (one finding per check and object); for csv, ocsf and asff --result picks the objects, default fail, accepted and unknown", "출력 형식: text, json(checks.json 그대로), csv(점검×객체 한 줄), ocsf·asff(점검×객체 한 건). csv·ocsf·asff는 --result로 객체를 고름(기본 취약·수용·판단 불가)"},
	"f_checks_include_infra": {"also list node infrastructure objects with the others", "노드 인프라 객체도 목록에 섞어 보기"},
	"f_checks_exclude_infra": {"csv, ocsf, asff: leave out the objects of node infrastructure components, whatever their result (default: exported)", "csv, ocsf, asff: 노드 인프라 구성 요소의 객체를 결과와 관계없이 빼기(기본: 내보냄)"},
	"f_checks_run":           {"add the posture checks to a result without checks.json", "checks.json이 없는 결과에 설정 점검 더하기"},
	"f_custom_checks":        {"custom posture check YAML file or directory (repeatable)", "사용자 정의 설정 점검 YAML 파일 또는 디렉터리 (반복 지정 가능)"},

	// scan
	"step_check":        {"Check", "점검"},
	"step_check_done":   {"%d checks · %d fail (%s)", "점검 %d개 · 취약 %d개 (%s)"},
	"step_check_failed": {"not written (see the warning)", "만들지 못함 (아래 경고)"},
	"w_chk_missing":     {"%s not found: no posture checks (put it next to kubeseek or set %s; --no-checks turns them off)", "%s 프로그램을 찾지 못해 설정 점검을 하지 않았습니다 (kubeseek와 같은 곳에 두거나 %s에 경로 지정, 끄려면 --no-checks)"},
	"w_chk_input":       {"no posture checks: input error (exit 2): %s", "설정 점검을 하지 못했습니다. 입력 오류(종료 2): %s"},
	"w_chk_defect":      {"no posture checks: engine fault (exit %d): %s", "설정 점검을 하지 못했습니다. 엔진 결함(종료 %d): %s"},
	"w_chk_failed":      {"no posture checks: %v", "설정 점검을 하지 못했습니다: %v"},

	// summary
	"chk_title":           {"Posture checks", "설정 점검"},
	"chk_line":            {"%d fail · %d undetermined · pass rate %s (coverage %s)", "취약 %d개 · 판단 불가 %d개 · 양호율 %s (판정 범위 %s)"},
	"chk_none_fail":       {"No check fails.", "취약한 점검이 없습니다."},
	"chk_more":            {"... and %d more failing checks", "... 외 취약 점검 %d개"},
	"chk_objects_n":       {"%d objects", "객체 %d개"},
	"chk_path_tag":        {"path holds", "경로 있음"},
	"chk_missing":         {"This result has no posture checks (no checks.json).", "이 결과에는 설정 점검이 없습니다(checks.json 없음)."},
	"chk_paths_untrusted": {"Path links of the checks are not shown: they were made with another report.", "점검과 경로의 연결은 다른 보고서 기준이라 보이지 않습니다."},
	"sum_next_checks":     {"posture checks", "설정 점검"},
	"chk_infra_left":      {"%d failing objects of node infrastructure components (%d checks) are left out above: --include-infra shows them", "노드 인프라 구성 요소의 취약 객체 %d개(점검 %d개)는 위 목록에서 뺐습니다. 보기: --include-infra"},

	// gate
	"chk_gate":               {"Gate: %s or higher checks fail on %d objects", "게이트: %s 이상 점검에서 취약한 객체 %d개"},
	"chk_gate_paths":         {"Gate: %d attack paths hold", "게이트: 성립한 공격 경로 %d개"},
	"chk_gate_unknown":       {"%d undetermined checks were not counted by the gate", "게이트가 세지 않은 판단 불가 점검 %d개"},
	"e_no_checks_gate":       {"--fail-on-checks could not be decided: no checks.json", "checks.json이 없어 --fail-on-checks를 판정할 수 없습니다"},
	"e_no_checks_gate_off":   {"--fail-on-checks needs the checks: it cannot be used with --no-checks", "--fail-on-checks는 점검이 있어야 합니다. --no-checks와 함께 쓸 수 없습니다"},
	"e_custom_checks_off":    {"--custom-checks needs the checks: it cannot be used with --no-checks", "--custom-checks는 점검이 있어야 합니다. --no-checks와 함께 쓸 수 없습니다"},
	"e_custom_checks_no_run": {"--custom-checks needs --run, which runs the checks", "--custom-checks는 점검을 실행하는 --run과 함께 써야 합니다"},
	"e_flag_value":           {"unknown value %[2]q for %[1]s", "%[1]s에 모르는 값 %[2]q"},

	// results
	"chk_res_pass":         {"Pass", "양호"},
	"chk_res_fail":         {"Fail", "취약"},
	"chk_res_unknown":      {"Undetermined", "판단 불가"},
	"chk_res_na":           {"Not applicable", "해당 없음"},
	"chk_res_not_assessed": {"Not assessed by the tool", "도구로 판정하지 않음"},
	"chk_why_code":         {"reason: %s", "이유: %s"},
	"chk_level_baseline":   {"PSS baseline", "PSS baseline"},
	"chk_level_restricted": {"PSS restricted", "PSS restricted"},

	// list
	"chk_head":        {"Posture checks  %s · PSS %s · %d checks", "설정 점검  %s · PSS %s · 점검 %d개"},
	"chk_counts":      {"%d fail · %d undetermined · %d pass · %d not applicable", "취약 %d개 · 판단 불가 %d개 · 양호 %d개 · 해당 없음 %d개"},
	"chk_rates":       {"pass rate %s (%d/%d) · coverage %s (%d/%d)", "양호율 %s (%d/%d) · 판정 범위 %s (%d/%d)"},
	"chk_by_checks":   {"by check", "점검 기준"},
	"chk_by_objects":  {"by object", "객체 기준"},
	"col_check":       {"CHECK", "점검"},
	"col_severity":    {"SEVERITY", "등급"},
	"col_result":      {"RESULT", "결과"},
	"col_objects":     {"OBJECTS", "객체"},
	"col_path":        {"PATH", "경로"},
	"col_control":     {"CONTROL", "통제"},
	"col_checks":      {"CHECKS", "점검"},
	"chk_none_shown":  {"No check to show.", "보일 점검이 없습니다."},
	"chk_hidden":      {"%d passed and %d not applicable are hidden: --result all", "양호 %d개, 해당 없음 %d개는 숨겼습니다. 보기: --result all"},
	"chk_filtered":    {"Filtered: %s", "걸러 본 결과: %s"},
	"chk_cond_group":  {"group %s", "묶음 %s"},
	"chk_cond_ns":     {"namespace %s", "네임스페이스 %s"},
	"chk_cond_result": {"result %s", "결과 %s"},
	"chk_ns_cluster":  {"%d cluster-scoped checks are left out by --namespace", "--namespace로 뺀 클러스터 범위 점검 %d개"},
	"chk_open":        {"Details:\tkubeseek checks %s %s", "항목 보기:\tkubeseek checks %s %s"},

	// one check
	"chk_sev":               {"severity %s", "등급 %s"},
	"chk_objs_of":           {"%d/%d objects", "객체 %d/%d"},
	"chk_result_is":         {"result %s", "결과 %s"},
	"chk_why":               {"Why undetermined: %s", "판단 불가 이유: %s"},
	"chk_basis":             {"Basis", "근거"},
	"chk_basis_custom":      {"Custom", "사용자 정의"},
	"chk_related":           {"Related references (not a compliance verdict)", "관련 근거 (준수 판정이 아닙니다)"},
	"chk_what":              {"What it checks", "무엇을 보나"},
	"chk_fix":               {"How to fix", "조치"},
	"chk_failed_objs":       {"Failing objects (%d)", "취약한 객체 (%d개)"},
	"chk_infra_head":        {"Node infrastructure components (%d)", "노드 인프라 구성 요소 (%d개)"},
	"chk_infra_tag":         {"[node infrastructure]", "[노드 인프라]"},
	"chk_infra_n":           {"(+%d node infrastructure)", "(노드 인프라 %d개 별도)"},
	"chk_unknown_objs":      {"Undetermined objects (%d)", "판단 불가 객체 (%d개)"},
	"chk_passed_objs":       {"%d objects pass", "양호 객체 %d개"},
	"chk_pods":              {"%[2]d of %[1]d Pods", "Pod %[1]d개 중 %[2]d개"},
	"chk_template":          {"from the template (no Pod)", "템플릿 기준(Pod 없음)"},
	"chk_val_withheld":      {"withheld", "가림"},
	"chk_val_not_collected": {"not collected", "수집하지 않음"},
	"chk_val_absent":        {"not set", "설정 없음"},
	"chk_more_objs":         {"... and %d more: --format json", "... 외 %d개: --format json"},
	"chk_alias":             {"%s is now %s", "%s는 이제 %s입니다"},

	// framework
	"chk_fw_head":     {"%s related references", "%s 관련 근거"},
	"chk_fw_note":     {"Check results linked to the framework's controls, for reference. Not a certification or compliance verdict.", "점검 결과를 통제 항목에 연결한 참고입니다. 인증·준수 판정이 아닙니다."},
	"chk_fw_untested": {"%d controls are not judged by the tool", "도구로 판정하지 않는 통제 %d개"},
	"e_no_framework":  {"this result has no %s mapping", "이 결과에는 %s 매핑이 없습니다"},

	// --run
	"chk_run_done":   {"Added checks.json to %s (%s)", "%s에 checks.json을 더했습니다 (%s)"},
	"e_checks_exist": {"%s already has checks.json: a new scan makes new ones", "%s에 이미 점검 결과가 있습니다. 새로 만들려면 다시 스캔하세요"},
	"h_checks_run":   {"Add the checks:\tkubeseek checks %s --run", "점검 더하기:\tkubeseek checks %s --run"},

	// check exceptions
	"f_checks_exceptions": {"risk acceptance file (kubeseek.exceptions.v1): failing objects it covers are shown accepted (default: " + exceptionsFile + " in the results directory)",
		"위험 수용 파일(kubeseek.exceptions.v1). 덮는 취약 객체를 수용으로 표시 (기본: 결과 폴더의 " + exceptionsFile + ")"},
	"chk_res_accepted":    {"Accepted", "수용됨"},
	"chk_accepted":        {"· %d accepted", "· 수용 %d개"},
	"chk_accepted_n":      {"(%d accepted)", "(수용 %d)"},
	"chk_hidden_acc":      {"%d accepted are hidden: --result accepted", "수용 %d개는 숨겼습니다. 보기: --result accepted"},
	"chk_exc":             {"accepted: %s", "수용: %s"},
	"chk_exc_until":       {"%s (until %s)", "%s (%s까지)"},
	"chk_exc_whole":       {"%d exceptions cover a whole check: %s", "점검 전체 예외 %d개: %s"},
	"chk_exc_other":       {"Check exceptions for another cluster, not applied: %s", "다른 클러스터용이라 적용하지 않은 점검 예외: %s"},
	"chk_exc_unknown":     {"Check exceptions naming a check this result does not have, not applied: %s", "이 결과에 없는 점검이라 적용하지 않은 예외: %s"},
	"chk_exc_unused":      {"Check exceptions that cover no failing object (to clean up): %s", "취약 객체를 하나도 덮지 않은 점검 예외(정리 대상): %s"},
	"chk_fw_no_exc":       {"Exceptions are not applied to control results.", "통제 결과에는 예외를 반영하지 않습니다."},
	"e_exc_check_unknown": {"exceptions file %s: exception %s names check %q, which does not exist", "예외 파일 %s: 예외 %s의 점검 %q가 없습니다"},
	"w_exc_check_alias":   {"exception %s: %s is now %s", "예외 %s: %s는 이제 %s입니다"},
	"e_exc_scenario_or_check": {"exceptions file %s: exception %s must give exactly one of scenario and check",
		"예외 파일 %s: 예외 %s에는 scenario와 check 중 하나만 적어야 합니다"},
	"e_exc_no_kind": {"exceptions file %s: exception %s: give scenario or check",
		"예외 파일 %s: 예외 %s에는 scenario와 check 중 하나를 적어야 합니다"},
	"e_exc_check_path": {"exceptions file %s: exception %s gives a path, which is for scenario exceptions only",
		"예외 파일 %s: 예외 %s의 path는 시나리오 예외에만 쓸 수 있습니다"},

	// errors and hints
	"e_no_checks":          {"%s has no checks.json", "%s에 checks.json이 없습니다"},
	"e_checks_mismatch":    {"checks.json in %s is not from the same snapshot as report.json", "%s의 checks.json이 report.json과 같은 스냅샷에서 나오지 않았습니다"},
	"e_checks_schema":      {"%s: unsupported checks format %q", "%s: 지원하지 않는 점검 형식 %q"},
	"e_unknown_check":      {"no check %q in %s", "%[2]s에 점검 %[1]q가 없습니다"},
	"e_checks_arg":         {"%q is neither a results directory nor a check id", "%q는 결과 디렉터리도 점검 ID도 아닙니다"},
	"e_checks_json_filter": {"--format json is checks.json as it is: no filters, id or --framework", "--format json은 checks.json 그대로입니다. 걸러 보기·ID·--framework와 함께 쓸 수 없습니다"},
	"e_framework_with":     {"--framework shows a framework's controls: no filters or id with it", "--framework는 기준 통제 항목 보기입니다. 걸러 보기·ID와 함께 쓸 수 없습니다"},
	"h_checks":             {"Posture checks:\tkubeseek checks %s", "설정 점검 보기:\tkubeseek checks %s"},
}

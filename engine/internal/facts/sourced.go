package facts

// Value sources.
//
// A collected setting may come as a sourced value {state, value, source}
// or, from the legacy collector, as the bare value. The source says what the
// value describes:
//
//   - PROCESS_CMDLINE, KUBELET_CONFIGZ: the running component's effective
//     setting.
//   - MIRROR_POD_SPEC, STATIC_POD_MANIFEST, CONFIG_FILE, API_OBJECT: the
//     declared definition the component was (or will be) started from.
//   - IMAGE_CONFIG: the image's default (container user).
//   - LEGACY_COLLECTOR: no source given (the current collector).
//
// The engine uses a value only in state PRESENT (ABSENT is a confirmed
// absence: the component default applies; NOT_OBSERVED and CONFLICT leave it
// undecided). When two sources of the same setting are both observed and
// disagree, the setting is undecided (block_on_observed_conflict): a running
// process and its definition that differ mean a change in flight, and the
// engine does not pick one.
const (
	SourceProcessCmdline   = "PROCESS_CMDLINE"
	SourceKubeletConfigz   = "KUBELET_CONFIGZ"
	SourceMirrorPodSpec    = "MIRROR_POD_SPEC"
	SourceStaticPod        = "STATIC_POD_MANIFEST"
	SourceConfigFile       = "CONFIG_FILE"
	SourceAPIObject        = "API_OBJECT"
	SourceImageConfig      = "IMAGE_CONFIG"
	SourceLegacyCollector  = "LEGACY_COLLECTOR"
	ValuePresent           = "PRESENT"
	ValueAbsent            = "ABSENT"
	ValueNotObserved       = "NOT_OBSERVED"
	ValueConflict          = "CONFLICT"
	legacyAbsentInAPIState = "ABSENT_IN_API"
)

// SourcedValue is one collected setting.
type SourcedValue struct {
	State  string
	Value  any
	Source string
}

// Sourced reads a sourced value envelope; a bare value is a PRESENT value of
// the legacy collector, a missing one NOT_OBSERVED.
func Sourced(v any) SourcedValue {
	if v == nil {
		return SourcedValue{State: ValueNotObserved, Source: SourceLegacyCollector}
	}
	m, ok := v.(map[string]any)
	if !ok {
		return SourcedValue{State: ValuePresent, Value: v, Source: SourceLegacyCollector}
	}
	st, hasState := m["state"].(string)
	if !hasState {
		return SourcedValue{State: ValuePresent, Value: v, Source: SourceLegacyCollector}
	}
	src := strOf(m["source"])
	if src == "" {
		src = SourceLegacyCollector
	}
	if st == legacyAbsentInAPIState {
		st = ValueAbsent
	}
	return SourcedValue{State: st, Value: m["value"], Source: src}
}

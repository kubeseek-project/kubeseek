package native

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/kubeseek-project/kubeseek/contracts/wire"
)

// Protocols.
const (
	ProtocolLegacy      = "legacy-jsonl-v1"
	ProtocolHelperQuery = "helper-query-v1"
	ProtocolEvaluator   = "native-evaluator-jsonl-v1"

	HelperQueryWire = "kubeseek/helper-query/v1"
)

// Limits of the registered transport.
const (
	legacyRequestMax     = 8<<20 - 1024
	legacyResponseMax    = 8 << 20
	evaluatorRequestMax  = 2 << 20
	evaluatorResponseMax = 64 << 20
	exchangeTimeout      = 10 * time.Second
)

// Transport errors. None of them may be turned into a decisive verdict.
var (
	ErrRequestTooLarge  = errors.New("helper_request_too_large")
	ErrResponseTooLarge = errors.New("helper_response_too_large")
	ErrTruncated        = errors.New("helper_response_truncated")
	ErrTimeout          = errors.New("helper_timeout")
	ErrFailed           = errors.New("helper_failed")
	ErrBadResponse      = errors.New("helper_response_invalid")
	ErrIdentity         = errors.New("helper_identity_mismatch")
)

func limits(protocol string) (req, resp int) {
	if protocol == ProtocolEvaluator {
		return evaluatorRequestMax, evaluatorResponseMax
	}
	return legacyRequestMax, legacyResponseMax
}

// Exchange is one request/response with its fingerprints.
type Exchange struct {
	Helper         *Helper
	Protocol       string
	Request        []byte // without the trailing LF
	RequestSHA256  string
	Response       map[string]any
	ResponseSHA256 string // of the stdout line without LF
	Duration       time.Duration
}

// Evidence renders the exchange fingerprints for result evidence.
func (x *Exchange) Evidence() map[string]any {
	return map[string]any{
		"helper_id": x.Helper.ID, "helper_sha256": x.Helper.SHA256, "protocol": x.Protocol,
		"request_sha256": x.RequestSHA256, "response_sha256": x.ResponseSHA256,
	}
}

// Call runs one exchange with a fresh helper process: the request line
// goes to stdin, exactly one line is read from stdout. The process gets at
// most 10 s and never more than the parent's remaining time; it is killed
// and reaped on cancellation, timeout or protocol violations. The binary's
// SHA-256 is checked right before it is started.
func Call(ctx context.Context, h *Helper, protocol string, request map[string]any) (*Exchange, error) {
	reqBytes, err := wire.Canonical(request)
	if err != nil {
		return nil, err
	}
	return CallRaw(ctx, h, protocol, reqBytes)
}

// CallRaw is Call with pre-encoded request bytes (no trailing LF).
func CallRaw(ctx context.Context, h *Helper, protocol string, reqBytes []byte) (*Exchange, error) {
	reqMax, respMax := limits(protocol)
	if len(reqBytes) > reqMax {
		return nil, fmt.Errorf("%w: %d > %d bytes", ErrRequestTooLarge, len(reqBytes), reqMax)
	}
	if got, err := FileSHA256(h.Path); err != nil || got != h.SHA256 {
		return nil, fmt.Errorf("%w: %s", ErrIdentity, h.Path)
	}
	cctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, h.Path)
	cmd.WaitDelay = time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 64 << 10}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: start: %v", ErrFailed, err)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := stdin.Write(append(append([]byte{}, reqBytes...), '\n'))
		stdin.Close()
		writeErr <- err
	}()
	line, readErr := readLine(stdout, respMax)
	_, _ = io.Copy(io.Discard, io.LimitReader(stdout, 1<<20))
	waitErr := cmd.Wait()
	dur := time.Since(start)
	if cctx.Err() != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: parent context ended: %v", ErrTimeout, ctx.Err())
		}
		return nil, fmt.Errorf("%w: exchange exceeded %s", ErrTimeout, exchangeTimeout)
	}
	if waitErr != nil {
		// a failed process is reported as such even if it also left a
		// partial line behind
		return nil, fmt.Errorf("%w: %v: %s", ErrFailed, waitErr, strings.TrimSpace(stderr.String()))
	}
	if readErr != nil {
		return nil, readErr
	}
	if err := <-writeErr; err != nil {
		return nil, fmt.Errorf("%w: request write: %v", ErrFailed, err)
	}
	v, err := wire.Decode(line, wire.Limits{MaxBytes: int64(respMax), MaxDepth: 256})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadResponse, err)
	}
	resp, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: response is not an object", ErrBadResponse)
	}
	return &Exchange{
		Helper: h, Protocol: protocol, Request: reqBytes, RequestSHA256: wire.SHA256Hex(reqBytes),
		Response: resp, ResponseSHA256: wire.SHA256Hex(line), Duration: dur,
	}, nil
}

// readLine reads one LF-terminated line of at most max bytes.
func readLine(r io.Reader, max int) ([]byte, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var out []byte
	for {
		chunk, err := br.ReadSlice('\n')
		out = append(out, chunk...)
		if len(out) > max+1 {
			return nil, fmt.Errorf("%w: more than %d bytes", ErrResponseTooLarge, max)
		}
		if err == nil {
			return bytes.TrimSuffix(out, []byte("\n")), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: %d bytes without a line end", ErrTruncated, len(out))
		}
		return nil, fmt.Errorf("%w: %v", ErrFailed, err)
	}
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// ---- protocol-specific response checks -----------------------------------

// QueryRequest builds a helper-query-v1 request.
func QueryRequest(requestID, operation string, fields map[string]any) map[string]any {
	req := map[string]any{"mode": ProtocolHelperQuery, "protocol": HelperQueryWire, "request_id": requestID, "operation": operation}
	for k, v := range fields {
		req[k] = v
	}
	return req
}

// CheckQueryResponse binds a helper-query-v1 response to its request.
func CheckQueryResponse(x *Exchange, requestID, operation string) (map[string]any, error) {
	r := x.Response
	if r["protocol"] != HelperQueryWire {
		return nil, fmt.Errorf("%w: protocol %v", ErrBadResponse, r["protocol"])
	}
	if r["request_sha256"] != x.RequestSHA256 {
		return nil, fmt.Errorf("%w: request_sha256 does not bind the request", ErrBadResponse)
	}
	status, _ := r["status"].(string)
	if _, ok := r["reason"].(string); !ok || status == "" {
		return nil, fmt.Errorf("%w: status/reason missing", ErrBadResponse)
	}
	if status != "ok" {
		return nil, fmt.Errorf("helper_query_status_%s: %v", status, r["reason"])
	}
	if r["request_id"] != requestID || r["operation"] != operation {
		return nil, fmt.Errorf("%w: response bound to another request/operation", ErrBadResponse)
	}
	res, ok := r["result"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: result missing", ErrBadResponse)
	}
	return res, nil
}

// EvaluatorAnswer is a checked native-evaluator-jsonl-v1 response.
type EvaluatorAnswer struct {
	Supported bool
	Allowed   *bool
	Reason    string
	Library   string
	Body      map[string]any
}

// CheckEvaluatorResponse validates the common native-evaluator fields and
// the library pin of the capability (when the registry declares one).
func CheckEvaluatorResponse(x *Exchange, cap *Capability) (*EvaluatorAnswer, error) {
	r := x.Response
	sup, ok := r["supported"].(bool)
	if !ok {
		return nil, fmt.Errorf("%w: supported missing", ErrBadResponse)
	}
	reason, ok := r["reason"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: reason missing", ErrBadResponse)
	}
	a := &EvaluatorAnswer{Supported: sup, Reason: reason, Body: r}
	if sup {
		al, ok := r["allowed"].(bool)
		if !ok {
			return nil, fmt.Errorf("%w: allowed missing on a supported answer", ErrBadResponse)
		}
		a.Allowed = &al
		lib, ok := r["library"].(string)
		if !ok {
			return nil, fmt.Errorf("%w: library missing", ErrBadResponse)
		}
		a.Library = lib
		if cap != nil && len(cap.ResponseLibrary) > 0 && !contains(cap.ResponseLibrary, lib) {
			return nil, fmt.Errorf("%w: library %q is not registered for %s", ErrBadResponse, lib, cap.ID)
		}
	}
	return a, nil
}

// LegacyAnswer is a checked legacy-jsonl-v1 response.
type LegacyAnswer struct {
	Supported bool
	Reason    string
	SDK       string
	Phase     string
	Body      map[string]any
}

// CheckLegacyResponse validates supported/reason/sdk and the result phase.
func CheckLegacyResponse(x *Exchange, cap *Capability) (*LegacyAnswer, error) {
	r := x.Response
	sup, ok := r["supported"].(bool)
	if !ok {
		return nil, fmt.Errorf("%w: supported missing", ErrBadResponse)
	}
	reason, ok := r["reason"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: reason missing", ErrBadResponse)
	}
	a := &LegacyAnswer{Supported: sup, Reason: reason, Body: r}
	if sup {
		sdk, ok := r["sdk"].(string)
		if !ok {
			return nil, fmt.Errorf("%w: sdk missing", ErrBadResponse)
		}
		a.SDK = sdk
		if cap != nil && len(cap.SDK) > 0 && !contains(cap.SDK, sdk) {
			return nil, fmt.Errorf("%w: sdk %q is not registered for %s", ErrBadResponse, sdk, cap.ID)
		}
		if ph, ok := r["api_phase"].(string); ok {
			a.Phase = ph
			if cap != nil && len(cap.ResultPhases) > 0 && !contains(cap.ResultPhases, ph) {
				return nil, fmt.Errorf("%w: api_phase %q is not a registered result phase of %s", ErrBadResponse, ph, cap.ID)
			}
		}
	}
	return a, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

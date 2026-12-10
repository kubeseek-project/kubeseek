package facts

func init() { Register("facts.read_data_candidates", readDataCandidates) }

var readVerbs = map[string]bool{"get": true, "list": true, "watch": true}
var dataResources = map[string]bool{"secrets": true, "configmaps": true}

// readDataCandidates: the data a read request of the step would
// return. Secret values are never collected; the row states that the
// response of an authorized read carries the object's data, bound to the
// request fingerprint and the read object.
func readDataCandidates(env *Env) Result {
	var rows []map[string]any
	for _, v := range env.Requests {
		req, ok := v.(map[string]any)
		if ok && strOf(req["operation"]) == "capture_traffic" {
			// passive capture: the plaintext of the flow the request names
			rows = append(rows, map[string]any{"kind": "CAPTURED_TRAFFIC", "request_fingerprint": req["fingerprint"],
				"data_ref": req["flow"], "data_origin": map[string]any{"kind": "PACKET_CAPTURE", "request_fingerprint": req["fingerprint"]},
				"value_collected": false, "hypothetical": true})
			continue
		}
		if !ok || !readVerbs[strOf(req["verb"])] || !dataResources[strOf(req["resource"])] {
			continue
		}
		if hasUnresolved(req) {
			return Incomplete("INPUT_MISSING", "read_request_unresolved", rows...)
		}
		rows = append(rows, map[string]any{
			"kind": "API_RESPONSE_DATA", "request_fingerprint": req["fingerprint"],
			"data_ref": req["target"], "resource": req["resource"], "namespace": req["namespace"], "name": req["name"],
			"data_origin":     map[string]any{"kind": "API_READ", "request_fingerprint": req["fingerprint"]},
			"value_collected": false, "hypothetical": true,
		})
	}
	return Complete(rows...)
}

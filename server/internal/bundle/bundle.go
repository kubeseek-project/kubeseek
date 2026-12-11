// Package bundle names the files of an evaluation's result, which the
// runner uploads and the server keeps.
package bundle

const (
	Report          = "report.json"
	Summary         = "report.json.summary.txt"
	Progress        = "report.json.progress.jsonl"
	HTML            = "report.html"
	Digest          = "digest.json"
	Connections     = "connections.json"
	Recommendations = "action-recommendations.json"
	Checks          = "checks.json" // posture checks (scenario-engine check)
	RunnerInfo      = "runner.json"
)

// Required files of every result; the others may be missing.
var Required = []string{Report, Digest, Connections, RunnerInfo}

// Optional files of a result.
var Optional = []string{Summary, Progress, HTML, Recommendations, Checks}

// Known reports whether name is a result file.
func Known(name string) bool {
	for _, n := range Required {
		if n == name {
			return true
		}
	}
	for _, n := range Optional {
		if n == name {
			return true
		}
	}
	return false
}

// Info is runner.json: what the runner did besides the files.
type Info struct {
	// Warnings are failures that did not stop the evaluation, for example
	// action-recommendation failing (the report is kept, as in kubeseek scan).
	Warnings []string `json:"warnings"`
	// Seconds each step took.
	Seconds map[string]float64 `json:"seconds"`
}

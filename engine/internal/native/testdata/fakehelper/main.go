// Command fakehelper is a test double for local evaluator helpers. Its
// behavior is chosen by the FAKE_MODE environment variable.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	req := strings.TrimSuffix(line, "\n")
	sum := sha256.Sum256([]byte(req))
	var m map[string]any
	_ = json.Unmarshal([]byte(req), &m)
	switch os.Getenv("FAKE_MODE") {
	case "query":
		out, _ := json.Marshal(map[string]any{"protocol": "kubeseek/helper-query/v1", "request_sha256": hex.EncodeToString(sum[:]),
			"status": "ok", "reason": "ok", "request_id": m["request_id"], "operation": m["operation"], "result": map[string]any{"echo": true}})
		fmt.Println(string(out))
	case "query-badsha":
		out, _ := json.Marshal(map[string]any{"protocol": "kubeseek/helper-query/v1", "request_sha256": strings.Repeat("0", 64),
			"status": "ok", "reason": "ok", "request_id": m["request_id"], "operation": m["operation"], "result": map[string]any{}})
		fmt.Println(string(out))
	case "evaluator":
		fmt.Println(`{"allowed":true,"library":"lib/v1","reason":"ok","supported":true}`)
	case "evaluator-unsupported":
		fmt.Println(`{"reason":"operation_unsupported","supported":false}`)
	case "evaluator-otherlib":
		fmt.Println(`{"allowed":true,"library":"other/v9","reason":"ok","supported":true}`)
	case "truncated":
		fmt.Print(`{"supported":true`)
	case "huge":
		w := bufio.NewWriter(os.Stdout)
		w.WriteString(`{"x":"`)
		for i := 0; i < 9<<20; i++ {
			w.WriteByte('a')
		}
		w.WriteString("\"}\n")
		w.Flush()
	case "sleep":
		time.Sleep(30 * time.Second)
	case "fail":
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(3)
	case "notjson":
		fmt.Println("hello")
	}
}

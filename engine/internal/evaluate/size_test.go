package evaluate

import (
	"testing"
	"unsafe"
)

// A path evaluation holds millions of results: a field that moves Result
// past the 192-byte allocation class adds a sixth to their memory (enough
// to take a large search over the memory guard).
func TestResultSizeClass(t *testing.T) {
	if n := unsafe.Sizeof(Result{}); n > 192 {
		t.Fatalf("Result is %d bytes, over the 192-byte allocation class", n)
	}
}

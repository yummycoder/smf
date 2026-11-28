package processor

import (
	"encoding/hex"
	"testing"
)

// Bytes from free-ran-ue gnb/snbridge_test.go (free5gc/ngap v1.2.0 encoder).
func TestClassifyNotifyTransfer(t *testing.T) {
	for _, c := range []struct {
		hex  string
		want notifyKind
	}{{"400028", notifyAllNotFulfilled}, {"400020", notifyAllFulfilled}, {"600028001040", notifyBuffer}} {
		raw, _ := hex.DecodeString(c.hex)
		got, err := classifyNotifyTransfer(raw)
		if err != nil || got != c.want {
			t.Fatalf("%s: got %v err %v, want %v", c.hex, got, err, c.want)
		}
	}
}

package log

import "testing"

func TestLevelGating(t *testing.T) {
	defer SetLogLevel(WarnLevel)

	SetLogLevel(AllLevel)
	if !IsDebugEnabled() || !IsTraceEnabled() {
		t.Fatal("all level must enable debug/trace")
	}
	SetLogLevel(InfoLevel)
	if IsDebugEnabled() || IsTraceEnabled() {
		t.Fatal("info level must disable debug/trace")
	}
	SetLogLevel(OffLevel)
	if IsDebugEnabled() || IsTraceEnabled() {
		t.Fatal("off level must disable debug/trace")
	}
}

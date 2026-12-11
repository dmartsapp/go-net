package raft

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sort"
	"strings"

	"github.com/hashicorp/go-hclog"
)

// hclogFor is Raft's logger: its warnings and errors, as l's records; nothing
// when l is nil.
func hclogFor(l *slog.Logger) hclog.Logger {
	if l == nil {
		return hclog.NewNullLogger()
	}
	return hclog.New(&hclog.LoggerOptions{
		Name:        "raft",
		Level:       hclog.Warn,
		Output:      slogWriter{l},
		JSONFormat:  true,
		DisableTime: true,
	})
}

// benign are warnings Raft gives whenever a member catches up - every new
// member, and every one back from a restart.
var benign = map[string]bool{
	"failed to get previous log":                 true,
	"appendEntries rejected, sending older logs": true,
}

// slogWriter turns hclog's JSON lines into slog records.
type slogWriter struct{ l *slog.Logger }

func (w slogWriter) Write(p []byte) (int, error) {
	for _, line := range bytes.Split(bytes.TrimSpace(p), []byte("\n")) {
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			w.l.Warn(strings.TrimSpace(string(line)))
			continue
		}
		level := slog.LevelWarn
		if m["@level"] == "error" {
			level = slog.LevelError
		}
		msg, _ := m["@message"].(string)
		if benign[msg] {
			continue
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			if !strings.HasPrefix(k, "@") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		attrs := make([]slog.Attr, 0, len(keys))
		for _, k := range keys {
			attrs = append(attrs, slog.Any(k, m[k]))
		}
		w.l.LogAttrs(context.Background(), level, "raft: "+msg, attrs...)
	}
	return len(p), nil
}

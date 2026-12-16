package imap

import "testing"

func TestMetricCommandBucketsClientInventedCommands(t *testing.T) {
	for cmd, want := range map[string]string{"FETCH": "FETCH", "UID": "UID", "HTTPS://192.0.2.1:993/": "UNKNOWN", "GET": "UNKNOWN", "": "UNKNOWN"} {
		if got := metricCommand(cmd); got != want {
			t.Errorf("metricCommand(%q) = %q, want %q", cmd, got, want)
		}
	}
}

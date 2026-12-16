package cmd

import "testing"

func TestHostMetricsOptions(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		disabled bool
	}{
		{nil, false},
		{[]string{"--disable-host-metrics"}, true},
		{[]string{"--disable-host-metrics=false"}, false},
	} {
		opts, err := parseConnectOptions(tc.args)
		if err != nil || opts.DisableHostMetrics != tc.disabled {
			t.Fatalf("args %v: disabled=%v err=%v", tc.args, opts.DisableHostMetrics, err)
		}
	}
}

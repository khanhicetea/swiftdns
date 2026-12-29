package main

import "testing"

func TestDialAddr(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:53":    "127.0.0.1:53",
		"0.0.0.0:53":      "127.0.0.1:53",
		":5399":           "127.0.0.1:5399",
		"[::]:53":         "[::1]:53",
		"192.168.1.10:53": "192.168.1.10:53",
	} {
		if got := dialAddr(in); got != want {
			t.Errorf("dialAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

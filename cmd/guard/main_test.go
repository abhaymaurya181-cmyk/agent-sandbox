package main

import (
	"reflect"
	"testing"
)

func TestParseArgs(t *testing.T) {
	cases := []struct {
		args  []string
		cmd   string
		flags []string
		ok    bool
	}{
		{[]string{"-c", "ls -la"}, "ls -la", nil, true},
		{[]string{"-lc", "npm test"}, "npm test", []string{"-l"}, true},
		{[]string{"-l", "-c", "npm test"}, "npm test", []string{"-l"}, true},
		{[]string{"-o", "pipefail", "-c", "a | b"}, "a | b", []string{"-o", "pipefail"}, true},
		{[]string{"--login", "-c", "x"}, "x", []string{"--login"}, true},
		{[]string{"-e", "-u", "-c", "make"}, "make", []string{"-e", "-u"}, true},
		{[]string{}, "", nil, false},
		{[]string{"-l"}, "", nil, false},
		{[]string{"script.sh"}, "", nil, false},
		{[]string{"-c"}, "", nil, false},
	}
	for _, c := range cases {
		cmd, flags, ok := parseArgs(c.args)
		if cmd != c.cmd || ok != c.ok || !reflect.DeepEqual(flags, c.flags) {
			t.Errorf("%q: got (%q, %q, %v)", c.args, cmd, flags, ok)
		}
	}
}

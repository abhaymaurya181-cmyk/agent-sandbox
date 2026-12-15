package main

import (
	"reflect"
	"testing"
)

func TestParseArgs(t *testing.T) {
	cases := []struct {
		args []string
		want shellCall
		ok   bool
	}{
		{[]string{"-c", "ls -la"}, shellCall{command: "ls -la"}, true},
		{[]string{"-lc", "npm test"}, shellCall{command: "npm test", flags: []string{"-l"}}, true},
		{[]string{"-l", "-c", "npm test"}, shellCall{command: "npm test", flags: []string{"-l"}}, true},
		// bash allows options after -c: the command is the first non-option argument
		{[]string{"-c", "-l", "npm test"}, shellCall{command: "npm test", flags: []string{"-l"}}, true},
		{[]string{"-o", "pipefail", "-c", "a | b"}, shellCall{command: "a | b", flags: []string{"-o", "pipefail"}}, true},
		{[]string{"--login", "-c", "x"}, shellCall{command: "x", flags: []string{"--login"}}, true},
		{[]string{"-e", "-u", "-c", "make"}, shellCall{command: "make", flags: []string{"-e", "-u"}}, true},
		{[]string{"-c", "echo $0 $1", "name", "arg"}, shellCall{command: "echo $0 $1", rest: []string{"name", "arg"}}, true},
		{[]string{"-c", "--", "-weird"}, shellCall{command: "-weird", rest: []string{}}, true},
		{[]string{}, shellCall{}, false},
		{[]string{"-l"}, shellCall{}, false},
		{[]string{"script.sh"}, shellCall{}, false},
		{[]string{"-c"}, shellCall{}, false},
	}
	for _, c := range cases {
		got, ok := parseArgs(c.args)
		if ok != c.ok || got.command != c.want.command || !same(got.flags, c.want.flags) || !same(got.rest, c.want.rest) {
			t.Errorf("%q: got %+v %v, want %+v %v", c.args, got, ok, c.want, c.ok)
		}
	}
}

func same(a, b []string) bool { return len(a) == len(b) && (len(a) == 0 || reflect.DeepEqual(a, b)) }

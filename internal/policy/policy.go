// Package policy decides what happens to a shell command an agent wants to run.
//
// A command is split into simple segments on ;, &&, || and newlines. A rule
// matches when every one of its regexes matches the same segment, so
// "git push origin main && rm -f x" is not mistaken for a force push. The first
// matching rule wins; if none match, the default action applies.
package policy

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

// Action is what the gate does with a command.
type Action string

const (
	Allow   Action = "allow"   // run it, just log it
	Deny    Action = "deny"    // refuse outright
	Approve Action = "approve" // hold until a human approves or denies
)

// Rule is one entry in the policy file.
type Rule struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Action      Action   `json:"action"`
	All         []string `json:"all"` // all regexes must match the same segment

	compiled []*regexp.Regexp
}

// Policy is an ordered list of rules plus a default.
type Policy struct {
	Default Action `json:"default"`
	Rules   []Rule `json:"rules"`
}

// Decision is the result of evaluating a command.
type Decision struct {
	Action Action `json:"action"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
}

var segmentSplit = regexp.MustCompile(`\s*(?:;|&&|\|\||\n)\s*`)

// Parse reads a policy from YAML and compiles its regexes.
func Parse(data []byte) (*Policy, error) {
	p := &Policy{}
	if err := yaml.UnmarshalStrict(data, p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if p.Default == "" {
		p.Default = Allow
	}
	if !valid(p.Default) {
		return nil, fmt.Errorf("default action %q must be allow, deny or approve", p.Default)
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Name == "" {
			return nil, fmt.Errorf("rule %d has no name", i)
		}
		if !valid(r.Action) {
			return nil, fmt.Errorf("rule %q: action %q must be allow, deny or approve", r.Name, r.Action)
		}
		if len(r.All) == 0 {
			return nil, fmt.Errorf("rule %q has no patterns in 'all'", r.Name)
		}
		for _, expr := range r.All {
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.Name, err)
			}
			r.compiled = append(r.compiled, re)
		}
	}
	return p, nil
}

// Load reads a policy file.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Evaluate decides what to do with a command.
func (p *Policy) Evaluate(command string) Decision {
	segments := segmentSplit.Split(strings.TrimSpace(command), -1)
	for _, r := range p.Rules {
		for _, seg := range segments {
			if r.matches(seg) {
				reason := r.Description
				if reason == "" {
					reason = "matched rule " + r.Name
				}
				return Decision{Action: r.Action, Rule: r.Name, Reason: reason}
			}
		}
	}
	return Decision{Action: p.Default, Reason: "no rule matched"}
}

func (r *Rule) matches(segment string) bool {
	if segment == "" {
		return false
	}
	for _, re := range r.compiled {
		if !re.MatchString(segment) {
			return false
		}
	}
	return true
}

func valid(a Action) bool { return a == Allow || a == Deny || a == Approve }

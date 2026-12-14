package cli

import (
	"bufio"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestMethodMenuListsEveryActiveMethodOnceAndHidesLegacy(t *testing.T) {
	seen := map[string]int{}
	for _, f := range methodMenu {
		for _, g := range f.groups {
			for _, n := range g.methods {
				m, ok := catalog.LookupMethod(n)
				if !ok || m.Family != f.family || m.Legacy {
					t.Fatalf("%s in %s/%s: unknown, legacy, or in the wrong family", n, f.title, g.title)
				}
				seen[n]++
			}
		}
	}
	for _, m := range catalog.Methods {
		want := 1
		if m.Legacy {
			want = 0
		}
		if seen[m.Name] != want {
			t.Errorf("%s (legacy=%v) is in the menu %d times, want %d", m.Name, m.Legacy, seen[m.Name], want)
		}
	}
}

// The update runs the repository in a shell command: only owner/name passes.
func TestRepoSlugRefusesShell(t *testing.T) {
	for _, ok := range []string{"CIAUB/C-Tunnel", "a_b/c.d-e"} {
		if !repoSlugRe.MatchString(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{"$(id)/x", "a/b;id", "a/b`id`", "a/b c", "a/../../b", "a", "a/b\n"} {
		if repoSlugRe.MatchString(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestConfirmIPv6Family(t *testing.T) {
	originalReader := reader
	t.Cleanup(func() { reader = originalReader })

	for _, tc := range []struct {
		name   string
		input  string
		method string
	}{
		{"yes", "y\n", "ipv6"},
		{"uppercase yes", "Y\n", "ipv6"},
		{"no", "n\n", "ipv4"},
		{"default", "\n", "ipv4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader = bufio.NewReader(strings.NewReader(tc.input))
			if got := Confirm("Use IPv6?", false); got != (tc.method == "ipv6") {
				t.Fatalf("IPv6 selection = %t for input %q, want %s", got, tc.input, tc.method)
			}
		})
	}
}

func TestChooseMethodForIPv6(t *testing.T) {
	originalReader := reader
	t.Cleanup(func() { reader = originalReader })

	for _, tc := range []struct {
		input, method string
		reverse       bool
	}{
		{"1\n1\n1\n1\n", "tcp", true},
		{"1\n4\n2\n2\n", "6to4", true},
		{"2\n4\n3\n", "ip6gre", false},
	} {
		reader = bufio.NewReader(strings.NewReader(tc.input))
		method, reverse, ok := chooseMethod(true)
		if !ok || method.Name != tc.method || reverse != tc.reverse {
			t.Errorf("chooseMethod(true) = (%q, %t, %t), want (%q, %t, true)", method.Name, reverse, ok, tc.method, tc.reverse)
		}
	}
}

package cli

import (
	"bufio"
	"os"
	"strings"
	"testing"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/tunnel"
)

func TestMethodMenuListsEveryActiveMethodOnceAndHidesLegacy(t *testing.T) {
	seen := map[string]int{}
	for _, f := range methodMenu {
		for _, g := range f.groups {
			for _, n := range g.methods {
				m, ok := catalog.LookupMethod(n)
				matches := m.Family == f.family && !m.Original()
				if f.family == originalsFamily {
					matches = m.Original()
				}
				if !ok || !matches || m.Legacy {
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
		{"1\n4\n2\n", "ipip", true},
		{"2\n3\n3\n", "wireguard", false},
	} {
		reader = bufio.NewReader(strings.NewReader(tc.input))
		method, reverse, ok := chooseMethod(true)
		if !ok || method.Name != tc.method || reverse != tc.reverse {
			t.Errorf("chooseMethod(true) = (%q, %t, %t), want (%q, %t, true)", method.Name, reverse, ok, tc.method, tc.reverse)
		}
	}
}

func TestConnectionTestReverseSelection(t *testing.T) {
	originalReader := reader
	t.Cleanup(func() { reader = originalReader })
	reader = bufio.NewReader(strings.NewReader("ws,wsmux,wss,wssmux,atlas,helios,quicgram\n\n"))
	got, ok := selectTestMethods()
	if !ok || strings.Join(got, ",") != "ws,wsmux,wss,wssmux,quic-datagram,atlas,helios" {
		t.Fatalf("unexpected selection %v (ok=%t)", got, ok)
	}
}

func TestChooseReverseLayer4InBothAddressFamilies(t *testing.T) {
	originalReader := reader
	t.Cleanup(func() { reader = originalReader })
	for _, ipv6 := range []bool{false, true} {
		for _, tc := range []struct{ choice, method string }{
			{"2\n1", "ws"}, {"2\n2", "wsmux"},
			{"3\n1", "wss"}, {"3\n2", "wssmux"},
			{"@1", catalog.MethodAtlas}, {"@2", catalog.MethodHelios},
		} {
			family := "1"
			if strings.HasPrefix(tc.choice, "@") {
				family = "2"
				tc.choice = "1\n" + tc.choice[1:]
			}
			reader = bufio.NewReader(strings.NewReader("1\n" + family + "\n" + tc.choice + "\n"))
			method, reverse, ok := chooseMethod(ipv6)
			if !ok || !reverse || method.Name != tc.method {
				t.Errorf("chooseMethod(IPv6=%t) = %q, Reverse=%t, selected=%t, want %s", ipv6, method.Name, reverse, ok, tc.method)
			}
		}
	}
}

func TestChooseOriginalGaming(t *testing.T) {
	old := reader
	defer func() { reader = old }()
	for _, mode := range []string{"1\n2\n2\n", "2\n1\n"} {
		for i, name := range []string{"game-udp", "game-fec", "game-dup"} {
			reader = bufio.NewReader(strings.NewReader(mode + string(rune('1'+i)) + "\n"))
			got, reverse, ok := chooseMethod(false)
			if !ok || got.Name != name || reverse != (mode[0] == '1') {
				t.Fatalf("mode %q: wanted %s, got %s", mode, name, got.Name)
			}
		}
	}
	reader = bufio.NewReader(strings.NewReader("1\n2\n3\n"))
	got, reverse, ok := chooseMethod(false)
	if !ok || !reverse || got.Name != "game-kcp" {
		t.Fatalf("reverse game-kcp selection = (%q, reverse=%t, ok=%t), want (game-kcp, true, true)", got.Name, reverse, ok)
	}
	reader = bufio.NewReader(strings.NewReader("1\n2\n3\n"))
	got, reverse, ok = chooseMethod(true)
	if !ok || !reverse || got.Name != "game-kcp" {
		t.Fatalf("reverse IPv6 game-kcp selection = (%q, reverse=%t, ok=%t), want (game-kcp, true, true)", got.Name, reverse, ok)
	}
}
func TestRestoreArchiveAcceptsLegacyDirectL4(t *testing.T) {
	raw := []byte(`{"panel_code":"saved","panel_port":8443,"tunnels":[{"name":"old","method":"tcp","role":"iran","direct_l4":true,"local_ip":"192.0.2.1","remote_ip":"192.0.2.2","index":1,"token":"00000000000000000000000000000000"}]}`)
	data, legacy, err := restoreArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	if legacy == nil || legacy.PanelCode != "saved" || legacy.PanelPort != 8443 {
		t.Fatalf("legacy panel settings missing: %+v", legacy)
	}
	backup, err := tunnel.ParseBackup(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(backup.Tunnels) != 1 || !backup.Tunnels[0].LegacyDirectL4() {
		t.Fatalf("archived tunnels: %+v", backup.Tunnels)
	}
	if label := methodLabel(backup.Tunnels[0]); label != "tcp (Legacy Direct L4)" {
		t.Fatalf("method label: %q", label)
	}
}

func TestRestoreArchiveRejectsInvalidLegacyState(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"format":"ctunnel-backup/unknown","tunnels":[]}`,
		`{"panel_code":"saved","tunnels":null}`,
		`{"panel_code":"saved","tunnels":[]}{}`,
		`{"panel_code":"saved","tunnels":[{"name":"bad","method":"unknown","role":"iran"}]}`,
	} {
		if _, _, err := restoreArchive([]byte(raw)); err == nil {
			t.Errorf("accepted an invalid backup %s", raw)
		}
	}
}

func TestRunInteractiveMenuFreshInstallSingleNineExits(t *testing.T) {
	origReader := reader
	origStoreDir := StoreDir
	origStdout := os.Stdout
	t.Cleanup(func() {
		reader = origReader
		StoreDir = origStoreDir
		os.Stdout = origStdout
	})

	for _, tc := range []struct {
		name  string
		input string
	}{
		{"single nine newline", "9\n"},
		{"single nine at EOF", "9"},
		{"persian nine newline", "۹\n"},
		{"bracketed paste nine", "\x1b[200~9\x1b[201~\n"},
		{"immediate EOF", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			StoreDir = t.TempDir() // clean fresh-install config directory (no state.json)
			devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
			if err == nil {
				os.Stdout = devNull
				defer devNull.Close()
			}
			reader = bufio.NewReader(strings.NewReader(tc.input))
			done := make(chan struct{})
			go func() {
				RunInteractiveMenu()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("RunInteractiveMenu did not exit on first press for input %q", tc.input)
			}
		})
	}
}

func assertNoPersianArabic(t *testing.T, label, value string) {
	t.Helper()
	for _, r := range value {
		if r >= 0x0600 && r <= 0x06FF {
			t.Errorf("%s contains Persian/Arabic rune %U in %q", label, r, value)
			return
		}
	}
}

func TestCLILabelsContainNoPersianOrArabicText(t *testing.T) {
	for _, f := range methodMenu {
		assertNoPersianArabic(t, "methodMenu.family", string(f.family))
		assertNoPersianArabic(t, "methodMenu.title", f.title)
		assertNoPersianArabic(t, "methodMenu.direct", f.direct)
		assertNoPersianArabic(t, "methodMenu.reverse", f.reverse)
		for _, g := range f.groups {
			assertNoPersianArabic(t, "methodGroup.title", g.title)
			assertNoPersianArabic(t, "methodGroup.desc", g.desc)
			for _, n := range g.methods {
				assertNoPersianArabic(t, "methodGroup.method", n)
			}
		}
	}

	for _, tf := range testMethodFamilies {
		assertNoPersianArabic(t, "testMethodFamilies.code", tf.code)
		assertNoPersianArabic(t, "testMethodFamilies.fam", string(tf.fam))
		assertNoPersianArabic(t, "testMethodFamilies.name", tf.name)
	}

	for _, opt := range botLanguageOpts {
		assertNoPersianArabic(t, "botLanguageOpts.Title", opt.Title)
		assertNoPersianArabic(t, "botLanguageOpts.Desc", opt.Desc)
	}
	for _, lang := range []string{"", "auto", "en", "fa"} {
		assertNoPersianArabic(t, "botLanguageLabel", botLanguageLabel(lang))
	}

	for _, m := range catalog.Methods {
		assertNoPersianArabic(t, "catalog.Method.Name", m.Name)
		assertNoPersianArabic(t, "catalog.Method.Title", m.Title)
		assertNoPersianArabic(t, "catalog.Method.Summary", m.Summary)
		assertNoPersianArabic(t, "catalog.Method.Family", string(m.Family))

		for _, reverse := range []bool{false, true} {
			opt := methodOpt(m, reverse)
			assertNoPersianArabic(t, "methodOpt.Title", opt.Title)
			assertNoPersianArabic(t, "methodOpt.Desc", opt.Desc)

			tc := catalog.TunnelConfig{Method: m.Name, Reverse: reverse, DirectL4: m.L4() && !reverse}
			assertNoPersianArabic(t, "methodLabel", methodLabel(tc))
			cat := CategorizeTunnel(tc)
			assertNoPersianArabic(t, "CategorizeTunnel.Title", cat.Title)
			assertNoPersianArabic(t, "CategorizeTunnel.Short", cat.Short)
		}
	}
}

func TestBotLanguageOptionsAndLabels(t *testing.T) {
	wantOpts := []string{"Auto (Telegram Default)", "English", "Persian"}
	if len(botLanguageOpts) != len(wantOpts) {
		t.Fatalf("len(botLanguageOpts) = %d, want %d", len(botLanguageOpts), len(wantOpts))
	}
	for i, want := range wantOpts {
		if botLanguageOpts[i].Title != want {
			t.Fatalf("botLanguageOpts[%d].Title = %q, want %q", i, botLanguageOpts[i].Title, want)
		}
	}
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"", "Auto (Telegram Default)"},
		{"auto", "Auto (Telegram Default)"},
		{"AUTO", "Auto (Telegram Default)"},
		{"en", "English"},
		{"fa", "Persian"},
	} {
		if got := botLanguageLabel(tc.lang); got != tc.want {
			t.Errorf("botLanguageLabel(%q) = %q, want %q", tc.lang, got, tc.want)
		}
	}
}

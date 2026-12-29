package schedule

import (
	"testing"
	"time"
)

// What is written has to be what reads back, or every screen lies about the
// schedule while cron runs it correctly.
//
// HourlySpec writes "0 0 */N * *" for anything over a day and GetIntervalHours
// matched only the two other forms, so every interval above 24 hours read back
// as 0 — which the menu, the Telegram bot and the web panel all render as
// "disabled". The job was installed, cron had it, the tunnels were refreshed on
// it, and nothing on the machine would admit it existed. An operator who set 48
// hours saw it off the next time they looked, set it again, and got the same
// job written twice.
func TestEveryIntervalReadsBackAsItWasWritten(t *testing.T) {
	for _, hours := range []int{1, 2, 3, 4, 6, 8, 12, 24, 48, 72, 168} {
		spec := HourlySpec(hours)
		if spec == "" {
			t.Errorf("%dh produced no schedule", hours)
			continue
		}
		got := intervalFromLine(spec + " /usr/local/bin/ctunnel restart-all # ctunnel-auto-refresh")
		if got != hours {
			t.Errorf("%dh was written as %q and reads back as %dh", hours, spec, got)
		}
	}
}

// Anything cron cannot express is rounded, and the rounding is something a
// caller can ask about rather than something it finds out later.
func TestAnIntervalCronCannotExpressIsReportedAsWhatItBecomes(t *testing.T) {
	for _, tc := range []struct{ asked, want int }{
		{0, 0}, {1, 1}, {2, 2}, {3, 3}, {4, 4},
		{5, 4}, {6, 6}, {7, 6}, {8, 8}, {9, 8}, {11, 8},
		{12, 12}, {13, 12}, {23, 12}, {24, 24},
		{25, 24}, {36, 24}, {47, 24}, {48, 48}, {70, 48}, {72, 72},
	} {
		if got := EffectiveHours(tc.asked); got != tc.want {
			t.Errorf("asking for %dh gives %dh, want %dh", tc.asked, got, tc.want)
		}
		if tc.asked > 0 && tc.asked < 24 && 24%EffectiveHours(tc.asked) != 0 {
			t.Errorf("EffectiveHours(%d) = %d does not divide 24", tc.asked, EffectiveHours(tc.asked))
		}
		// And what it becomes is what the crontab reads back as.
		if tc.asked > 0 {
			line := HourlySpec(tc.asked) + " cmd # marker"
			if got := intervalFromLine(line); got != tc.want {
				t.Errorf("asking for %dh installed %q, which reads back as %dh, want %dh",
					tc.asked, HourlySpec(tc.asked), got, tc.want)
			}
		}
	}
}

// Nothing off the schedule is read as a schedule.
func TestALineThatIsNotAnIntervalReadsAsDisabled(t *testing.T) {
	for _, line := range []string{
		"30 4 * * 1 cmd # marker", // a weekly job at a fixed time
		"@reboot cmd # marker",
		"",
	} {
		if got := intervalFromLine(line); got != 0 {
			t.Errorf("%q read back as %dh", line, got)
		}
	}
}

func TestNextRunFollowsTheCronLine(t *testing.T) {
	loc := time.FixedZone("IRST", 3*3600+1800)
	at := func(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, loc) }
	for _, c := range []struct {
		hours int
		now   time.Time
		want  time.Time
	}{
		{0, at(3, 10, 5), time.Time{}},
		{1, at(3, 10, 5), at(3, 11, 0)},
		{6, at(3, 10, 5), at(3, 12, 0)},
		{6, at(3, 12, 0), at(3, 18, 0)},
		{6, at(3, 23, 59), at(4, 0, 0)},
		{24, at(3, 10, 5), at(4, 0, 0)},
		{48, at(3, 10, 5), at(5, 0, 0)}, // "0 0 */2 * *": days 1,3,5…
		{50, at(4, 1, 0), at(5, 0, 0)},  // rounded down to 48
	} {
		if got := NextRun(c.hours, c.now); !got.Equal(c.want) {
			t.Errorf("NextRun(%d, %v) = %v, want %v", c.hours, c.now, got, c.want)
		}
	}
}

func TestHourlySpecAtAndRoundTrip(t *testing.T) {
	cases := []struct {
		hours, hour, minute int
		wantSpec            string
		wantH, wantHr       int
	}{
		{1, 0, 0, "0 * * * *", 1, 0},
		{6, 0, 0, "0 */6 * * *", 6, 0},
		{24, 0, 0, "0 0 * * *", 24, 0},
		{48, 0, 0, "0 0 */2 * *", 48, 0},
		{1, 6, 15, "15 * * * *", 1, 0},
		{6, 2, 30, "30 2,8,14,20 * * *", 6, 2},
		{6, 14, 45, "45 2,8,14,20 * * *", 6, 2},
		{12, 18, 0, "0 6,18 * * *", 12, 6},
		{24, 6, 0, "0 6 * * *", 24, 6},
		{24, 18, 45, "45 18 * * *", 24, 18},
		{48, 12, 30, "30 12 */2 * *", 48, 12},
		{50, 12, 30, "30 12 */2 * *", 48, 12},
		{0, 6, 30, "", 0, 0},
		{24, 24, 0, "", 0, 0},
		{24, 6, 60, "", 0, 0},
	}
	for _, tc := range cases {
		spec := HourlySpecAt(tc.hours, tc.hour, tc.minute)
		if spec != tc.wantSpec {
			t.Errorf("HourlySpecAt(%d, %d, %d) = %q, want %q", tc.hours, tc.hour, tc.minute, spec, tc.wantSpec)
			continue
		}
		if spec == "" {
			continue
		}
		gotH, gotHr, gotMin := scheduleFromLine(spec + " /usr/local/bin/ctunnel restart-all # ctunnel-auto-refresh")
		if gotH != tc.wantH || gotHr != tc.wantHr || gotMin != tc.minute {
			t.Errorf("round-trip %q = (%d, %d, %d), want (%d, %d, %d)", spec, gotH, gotHr, gotMin, tc.wantH, tc.wantHr, tc.minute)
		}
	}
}

func TestInvalidAnchoredLinesReadAsDisabled(t *testing.T) {
	for _, line := range []string{
		"30 4 * * 1 cmd # marker",
		"60 0 * * * cmd # marker",
		"0 25 * * * cmd # marker",
		"0 1,5 * * * cmd # marker",
		"0 8,2 * * * cmd # marker",
		"0 0 */0 * * cmd # marker",
		"@reboot cmd # marker",
		"",
	} {
		if h, hr, min := scheduleFromLine(line); h != 0 || hr != 0 || min != 0 {
			t.Errorf("%q read back as (%d, %d, %d), want (0, 0, 0)", line, h, hr, min)
		}
	}
}

func TestNextRunAtFollowsAnchor(t *testing.T) {
	loc := time.FixedZone("IRST", 3*3600+1800)
	at := func(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, loc) }
	for _, tc := range []struct {
		hours, hour, minute int
		now, want           time.Time
	}{
		{0, 6, 30, at(3, 10, 5), time.Time{}},
		{1, 0, 30, at(3, 10, 5), at(3, 10, 30)},
		{1, 0, 30, at(3, 10, 30), at(3, 11, 30)},
		{6, 2, 15, at(3, 7, 0), at(3, 8, 15)},
		{6, 2, 15, at(3, 21, 0), at(4, 2, 15)},
		{24, 6, 0, at(3, 5, 59), at(3, 6, 0)},
		{24, 6, 0, at(3, 6, 0), at(4, 6, 0)},
		{24, 18, 45, at(3, 10, 5), at(3, 18, 45)},
		{48, 12, 30, at(3, 12, 0), at(3, 12, 30)},
		{48, 12, 30, at(3, 12, 30), at(5, 12, 30)},
		{24, 25, 0, at(3, 10, 5), time.Time{}},
	} {
		if got := NextRunAt(tc.hours, tc.hour, tc.minute, tc.now); !got.Equal(tc.want) {
			t.Errorf("NextRunAt(%d, %d, %d, %v) = %v, want %v", tc.hours, tc.hour, tc.minute, tc.now, got, tc.want)
		}
	}
}

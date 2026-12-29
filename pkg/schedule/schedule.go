// Ported from BackPack by Amin Mohammadi (AminMGMT), AGPL-3.0:
// https://github.com/AminMGMT/BackPack — see NOTICE.

// Package schedule keeps C-Tunnel's cron jobs: the Auto Refresh restart.
package schedule

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AutoRefreshMarker tags the Auto Refresh line in the crontab.
const AutoRefreshMarker = "ctunnel-auto-refresh"

// BinPath is the command cron runs.
const BinPath = "/usr/local/bin/ctunnel"

// EffectiveHours returns the interval a request for `hours` actually produces.
//
// Sub-24h cron intervals (`0 */N * * *`) reset at midnight, so an interval that
// does not divide 24 fires twice close together across midnight (for example
// every 23h fires at 23:00 and 00:00). Sub-day intervals therefore round down
// to the largest divisor of 24 (1, 2, 3, 4, 6, 8, 12, 24), and intervals above
// a day round down to whole multiples of 24 hours.
func EffectiveHours(hours int) int {
	switch {
	case hours <= 0:
		return 0
	case hours < 24:
		for d := hours; d >= 1; d-- {
			if 24%d == 0 {
				return d
			}
		}
		return 1
	case hours == 24:
		return 24
	default:
		return (hours / 24) * 24
	}
}

func validClock(hour, minute int) bool {
	return hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59
}

// HourlySpecAt returns a cron schedule string for the effective interval
// anchored at hour:minute on the server clock. When hour and minute are both 0,
// it emits the legacy midnight-aligned specs.
func HourlySpecAt(hours, hour, minute int) string {
	h := EffectiveHours(hours)
	if h <= 0 || !validClock(hour, minute) {
		return ""
	}
	if hour == 0 && minute == 0 {
		return HourlySpec(h)
	}
	switch {
	case h == 1:
		return fmt.Sprintf("%d * * * *", minute)
	case h < 24:
		count := 24 / h
		hrs := make([]int, count)
		for k := 0; k < count; k++ {
			hrs[k] = (hour + k*h) % 24
		}
		sort.Ints(hrs)
		parts := make([]string, len(hrs))
		for i, v := range hrs {
			parts[i] = strconv.Itoa(v)
		}
		return fmt.Sprintf("%d %s * * *", minute, strings.Join(parts, ","))
	case h == 24:
		return fmt.Sprintf("%d %d * * *", minute, hour)
	default:
		days := h / 24
		return fmt.Sprintf("%d %d */%d * *", minute, hour, days)
	}
}

// HourlySpec returns a cron schedule string that fires every effective interval.
func HourlySpec(hours int) string {
	h := EffectiveHours(hours)
	switch {
	case h <= 0:
		return ""
	case h == 1:
		return "0 * * * *"
	case h < 24:
		return fmt.Sprintf("0 */%d * * *", h)
	case h == 24:
		return "0 0 * * *"
	default:
		days := h / 24
		return fmt.Sprintf("0 0 */%d * *", days)
	}
}

// readCrontab returns the current crontab lines, and tells "there is no
// crontab" apart from "the crontab could not be read".
//
// It used to answer both with nil, and SetCron then wrote a crontab built from
// that nil — which is a crontab containing one line, ours. So any transient
// failure of `crontab -l` turned installing a C-Tunnel job into deleting every
// other job on the machine: the operator's backups, their certificate renewals,
// their own scripts, gone, with the program reporting success.
//
// "No crontab for <user>" is the one failure that genuinely means empty, and
// every cron implementation in use says those words. Anything else is a read
// that did not happen, and a write built on it is a guess about what was there.
func readCrontab() ([]string, error) {
	out, err := exec.Command("crontab", "-l").Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && noCrontabYet(ee.Stderr) {
			return nil, nil
		}
		return nil, fmt.Errorf("could not read the current crontab: %w", err)
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// noCrontabYet reports whether cron's complaint is the ordinary "this user has
// no crontab", which is an empty crontab and not a failure.
func noCrontabYet(stderr []byte) bool {
	return strings.Contains(strings.ToLower(string(stderr)), "no crontab")
}

// writeCrontab installs the given lines as the crontab.
func writeCrontab(lines []string) error {
	cmd := exec.Command("crontab", "-")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	return cmd.Run()
}

// SetCron installs (or replaces) a marked cron job. An empty spec removes it.
// Each job is tagged with a trailing `# <marker>` comment for identification.
func SetCron(marker, spec, command string) error {
	current, err := readCrontab()
	if err != nil {
		// Refusing leaves the schedule as it was, which is recoverable.
		// Writing would replace every job on this machine with ours.
		return err
	}
	var kept []string
	for _, l := range current {
		if !strings.Contains(l, "# "+marker) {
			kept = append(kept, l)
		}
	}
	if spec != "" {
		kept = append(kept, fmt.Sprintf("%s %s # %s", spec, command, marker))
	}
	return writeCrontab(kept)
}

// RemoveCron deletes a marked cron job.
func RemoveCron(marker string) error {
	return SetCron(marker, "", "")
}

var scheduleLineRe = regexp.MustCompile(`^(\d{1,2})\s+(\*|\d{1,2}(?:,\d{1,2})*|\*/\d+)\s+(\*|\*/\d+)\s+\*\s+\*(?:\s|$)`)

// GetIntervalHours returns the configured interval (in hours) for a marker, or
// 0 if it is not scheduled.
func GetIntervalHours(marker string) int {
	h, _, _ := GetSchedule(marker)
	return h
}

// GetSchedule returns the configured interval (hours) and anchor hour/minute
// for a marker, or (0, 0, 0) if it is not scheduled.
func GetSchedule(marker string) (hours, hour, minute int) {
	current, _ := readCrontab()
	for _, l := range current {
		if !strings.Contains(l, "# "+marker) {
			continue
		}
		return scheduleFromLine(l)
	}
	return 0, 0, 0
}

// scheduleFromLine reads interval hours and anchor hour/minute from one crontab
// line, or (0, 0, 0) for a line that does not match HourlySpec or HourlySpecAt.
func scheduleFromLine(l string) (hours, hour, minute int) {
	m := scheduleLineRe.FindStringSubmatch(strings.TrimLeft(l, " \t"))
	if m == nil {
		return 0, 0, 0
	}
	minVal, err := strconv.Atoi(m[1])
	if err != nil || minVal < 0 || minVal > 59 {
		return 0, 0, 0
	}
	hrField, domField := m[2], m[3]
	if domField == "*" {
		if hrField == "*" {
			return 1, 0, minVal
		}
		if strings.HasPrefix(hrField, "*/") {
			n, err := strconv.Atoi(hrField[2:])
			if err != nil || n <= 0 || n >= 24 {
				return 0, 0, 0
			}
			return n, 0, minVal
		}
		if strings.Contains(hrField, ",") {
			parts := strings.Split(hrField, ",")
			if len(parts) < 2 || 24%len(parts) != 0 {
				return 0, 0, 0
			}
			hrs := make([]int, len(parts))
			for i, p := range parts {
				h, err := strconv.Atoi(p)
				if err != nil || h < 0 || h > 23 || (i > 0 && h <= hrs[i-1]) {
					return 0, 0, 0
				}
				hrs[i] = h
			}
			step := 24 / len(hrs)
			for i := 1; i < len(hrs); i++ {
				if hrs[i]-hrs[i-1] != step {
					return 0, 0, 0
				}
			}
			return step, hrs[0], minVal
		}
		h, err := strconv.Atoi(hrField)
		if err != nil || h < 0 || h > 23 {
			return 0, 0, 0
		}
		return 24, h, minVal
	}
	if strings.HasPrefix(domField, "*/") {
		if strings.Contains(hrField, ",") || strings.HasPrefix(hrField, "*/") || hrField == "*" {
			return 0, 0, 0
		}
		h, err := strconv.Atoi(hrField)
		if err != nil || h < 0 || h > 23 {
			return 0, 0, 0
		}
		days, err := strconv.Atoi(domField[2:])
		if err != nil || days <= 0 {
			return 0, 0, 0
		}
		return days * 24, h, minVal
	}
	return 0, 0, 0
}

// intervalFromLine reads the interval out of one crontab line, or 0 for a line
// that is not one of the forms HourlySpec or HourlySpecAt writes.
func intervalFromLine(l string) int {
	h, _, _ := scheduleFromLine(l)
	return h
}

// SetAutoRefresh restarts every tunnel every hours hours; 0 turns it off.
func SetAutoRefresh(hours int) error {
	return SetCron(AutoRefreshMarker, HourlySpec(hours), BinPath+" restart-all")
}

// SetAutoRefreshAt restarts every tunnel every hours hours anchored at
// hour:minute on the server clock; 0 turns it off.
func SetAutoRefreshAt(hours, hour, minute int) error {
	if EffectiveHours(hours) <= 0 {
		return RemoveCron(AutoRefreshMarker)
	}
	if !validClock(hour, minute) {
		return fmt.Errorf("invalid restart time %02d:%02d", hour, minute)
	}
	return SetCron(AutoRefreshMarker, HourlySpecAt(hours, hour, minute), BinPath+" restart-all")
}

// AutoRefreshHours returns the current auto-refresh interval (0 = disabled).
func AutoRefreshHours() int {
	return GetIntervalHours(AutoRefreshMarker)
}

// AutoRefreshSchedule returns the current auto-refresh interval (0 = disabled)
// and anchor hour/minute on the server clock.
func AutoRefreshSchedule() (hours, hour, minute int) {
	return GetSchedule(AutoRefreshMarker)
}

// NextRun is when the cron line HourlySpec(hours) next fires after now, in
// now's location (cron uses the server's local time). Zero when off.
func NextRun(hours int, now time.Time) time.Time {
	return NextRunAt(hours, 0, 0, now)
}

// NextRunAt is when HourlySpecAt(hours, hour, minute) next fires after now, in
// now's location (cron uses the server's local time). Zero when off.
func NextRunAt(hours, hour, minute int, now time.Time) time.Time {
	hours = EffectiveHours(hours)
	if hours == 0 || !validClock(hour, minute) {
		return time.Time{}
	}
	t := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), minute, 0, 0, now.Location())
	if !t.After(now) {
		t = t.Add(time.Hour)
	}
	for i := 0; i < 24*62; i++ {
		switch {
		case hours == 1:
			return t
		case hours < 24:
			if ((t.Hour()-hour)%hours+hours)%hours == 0 {
				return t
			}
		case hours == 24:
			if t.Hour() == hour {
				return t
			}
		default:
			if t.Hour() == hour && (t.Day()-1)%(hours/24) == 0 {
				return t
			}
		}
		t = t.Add(time.Hour)
	}
	return time.Time{}
}

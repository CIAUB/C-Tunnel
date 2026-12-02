package tunnel

import (
	"strconv"
	"strings"

	"ctunnel/pkg/catalog"
)

// GetStatusesWithUptime reads the panel's service states and start times in one
// systemctl call. Results are keyed by unit ID because systemd can omit units or
// return them in a different order.
func GetStatusesWithUptime(tcs []catalog.TunnelConfig) []Status {
	out := make([]Status, len(tcs))
	if len(tcs) == 0 {
		return out
	}
	units := make([]string, len(tcs))
	for i, tc := range tcs {
		units[i] = Unit(tc)
	}
	args := append([]string{"show", "--property=Id,ActiveState,ActiveEnterTimestampMonotonic", "--"}, units...)
	text, _ := Run("systemctl", args...)
	states := readSystemdStatus(text, monotonicMicros())
	for i, tc := range tcs {
		snapshot := states[units[i]]
		out[i] = statusFor(tc, snapshot.Service)
		out[i].UptimeSec = snapshot.UptimeSec
	}
	return out
}

func readSystemdStatus(text string, nowMicros uint64) map[string]Status {
	states := make(map[string]Status)
	var id string
	var snapshot Status
	var startedMicros uint64
	save := func() {
		if id != "" {
			if snapshot.Service == "active" && startedMicros > 0 && startedMicros <= nowMicros {
				seconds := (nowMicros - startedMicros) / 1_000_000
				snapshot.UptimeSec = &seconds
			}
			states[id] = snapshot
		}
		id, snapshot, startedMicros = "", Status{}, 0
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			save()
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "Id":
			id = value
		case "ActiveState":
			snapshot.Service = value
		case "ActiveEnterTimestampMonotonic":
			if started, err := strconv.ParseUint(value, 10, 64); err == nil {
				startedMicros = started
			}
		}
	}
	save()
	return states
}

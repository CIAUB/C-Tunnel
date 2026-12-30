package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"ctunnel/pkg/catalog"
	"ctunnel/pkg/fleetupdate"
)

func fleetPolicyMenuTitle(disabled bool) string {
	if disabled {
		return "Remote fleet updates: Disabled"
	}
	return "Remote fleet updates: Enabled"
}

func updateMenuOpts(disabled bool) []MenuOpt {
	return []MenuOpt{
		{"Update now", "install the latest GitHub release"},
		{"Change repository", "use another GitHub repository"},
		{"Fleet Update (All Tunneled Servers)", "update paired peers over authenticated tunnels, hub last"},
		{fleetPolicyMenuTitle(disabled), "allow or block remote fleet updates to this server"},
	}
}

func toggleFleetUpdatePolicy(st *catalog.Store) {
	st.FleetUpdateDisabled = !st.FleetUpdateDisabled
	if err := st.Save(); err != nil {
		Err("Could not save fleet update policy: " + err.Error())
		return
	}
	if st.FleetUpdateDisabled {
		Ok("Remote fleet updates are now Disabled on this server.")
	} else {
		Ok("Remote fleet updates are now Enabled on this server.")
	}
}

func fleetUpdateScreen() {
	Header()
	Title("Fleet Update (All Tunneled Servers)")
	mgr := fleetupdate.NewManager(StoreDir)
	Info("Checking paired tunnel peers...")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	snap, err := mgr.Peers(ctx)
	cancel()
	if err != nil {
		Err("Could not inspect fleet peers: " + err.Error())
		return
	}
	KV("This server (Hub)", fmt.Sprintf("%s · %s · v%s", snap.Self.Hostname, snap.Self.Arch, snap.Self.Version))
	if snap.Self.FleetUpdateDisabled {
		Warn("Remote fleet updates are currently Disabled on this server (local Hub updates still work).")
	}
	fmt.Println()
	if len(snap.Peers) == 0 {
		Info("No paired tunnel peers found.")
	} else {
		for _, p := range snap.Peers {
			status := "unreachable"
			if p.Reachable && p.Allowed {
				status = "ready"
			} else if p.Reachable && !p.Allowed {
				status = "blocked"
			}
			line := fmt.Sprintf("%-10s  %-6s  %-7s  v%-7s  %s", p.Name, p.Arch, p.Transport, p.Version, status)
			if p.Reason != "" {
				line += " (" + p.Reason + ")"
			}
			fmt.Println("   " + line)
		}
	}

	choice := ChooseOpt("Fleet Update Source", []MenuOpt{
		{"GitHub release (Relay from hub)", "download once here and stream through tunnels"},
		{"GitHub release (Peers direct)", "peers pull from GitHub, fallback to hub relay"},
		{"Local offline .tar.gz bundle(s)", "stream verified release archive(s) from disk"},
	})
	var req fleetupdate.StartRequest
	switch choice {
	case 1:
		req.Mode = "github"
		req.Delivery = "relay"
		req.Version = Ask("Release version (latest or vX.Y.Z)", "latest")
	case 2:
		req.Mode = "github"
		req.Delivery = "peer_direct"
		req.Version = Ask("Release version (latest or vX.Y.Z)", "latest")
	case 3:
		req.Mode = "upload"
		rawPaths := Ask("Path(s) to .tar.gz bundle(s), comma-separated", "")
		for _, part := range strings.Split(rawPaths, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if _, err := os.Stat(p); err != nil {
				Err("Cannot access bundle file " + p + ": " + err.Error())
				return
			}
			req.Uploads = append(req.Uploads, fleetupdate.UploadedBundle{Path: p})
		}
		if len(req.Uploads) == 0 {
			Warn("No bundle files provided.")
			return
		}
	default:
		return
	}

	if len(snap.Peers) > 0 {
		rawPeers := strings.TrimSpace(Ask("Peer names to update (comma-separated, Enter = all)", ""))
		if rawPeers != "" {
			for _, part := range strings.Split(rawPeers, ",") {
				if n := strings.TrimSpace(part); n != "" {
					req.PeerNames = append(req.PeerNames, n)
				}
			}
		}
	}
	req.IncludeSelf = Confirm("Also update this server (Hub) last after all peers complete?", true)
	if !Confirm("Start fleet update now?", false) {
		Info("Fleet update cancelled.")
		return
	}

	job, err := mgr.Start(context.Background(), req)
	if err != nil {
		Err("Could not start fleet update: " + err.Error())
		return
	}
	Info("Started fleet update job " + job.ID)

	lastSummary := ""
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		st := mgr.Status()
		var parts []string
		for _, p := range st.Peers {
			parts = append(parts, fmt.Sprintf("%s:%s(%d%%)", p.Name, p.Stage, p.Percent))
		}
		if st.Self != nil {
			parts = append(parts, fmt.Sprintf("self:%s(%d%%)", st.Self.Stage, st.Self.Percent))
		}
		summary := strings.Join(parts, "  ")
		if summary != lastSummary {
			Info(summary)
			lastSummary = summary
		}
		if !st.Running {
			fmt.Println()
			Title("Fleet Update Result: " + strings.ToUpper(st.State))
			if st.Error != "" {
				Err(st.Error)
			}
			for _, p := range st.Peers {
				printFleetPeerResult(p)
			}
			if st.Self != nil {
				printFleetPeerResult(*st.Self)
			}
			return
		}
		<-ticker.C
	}
}

func printFleetPeerResult(p fleetupdate.PeerResult) {
	msg := fmt.Sprintf("%-10s  %-9s  v%s -> v%s", p.Name, p.Stage, p.OldVersion, p.NewVersion)
	if p.Error != "" {
		msg += " · " + p.Error
	}
	switch p.Stage {
	case "updated":
		Ok(msg)
	case "skipped", "cancelled":
		Warn(msg)
	default:
		Err(msg)
	}
}

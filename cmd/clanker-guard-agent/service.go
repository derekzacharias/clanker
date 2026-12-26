package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/service"
)

// cmdService manages the background service that keeps an enrolled endpoint
// reachable. It exists so an operator never has to write a unit file: the
// installer calls `service install` and the endpoint is simply online.
func cmdService(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: clanker-guard-agent service install|uninstall|start|stop|restart|status")
		return 3
	}
	action := args[0]
	fs := flag.NewFlagSet("service "+action, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	asJSON := fs.Bool("json", false, "machine-readable output (status)")
	managed := fs.Bool("managed", false, "use the explicit privileged managed patch service path (requires root/administrator)")
	if err := fs.Parse(args[1:]); err != nil {
		return 3
	}
	if *configPath == "" {
		*configPath = agent.ConfigPath()
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine this binary's path: "+err.Error())
		return 4
	}
	mgr := service.New(exe, *configPath)
	mgr.Managed = *managed
	ctx := context.Background()

	switch action {
	case "install":
		// The service runs `watch`, which needs an enrollment to be meaningful.
		cfg, cfgErr := agent.LoadConfig(*configPath)
		if cfgErr != nil {
			if errors.Is(cfgErr, agent.ErrNotEnrolled) {
				fmt.Fprintln(os.Stderr, "error: this agent is not enrolled, so there is nothing to keep available")
				fmt.Fprintln(os.Stderr, "  clanker-guard-agent enroll --server URL --enroll-token TOKEN")
				return 3
			}
			fmt.Fprintln(os.Stderr, "error: "+cfgErr.Error())
			return 3
		}
		if *managed && !cfg.ManagedPatching {
			fmt.Fprintln(os.Stderr, "error: opt in before installing the privileged managed patch service")
			fmt.Fprintf(os.Stderr, "  clanker-guard-agent managed-patching enable --config %q\n", *configPath)
			fmt.Fprintln(os.Stderr, "  then run this command as root/administrator with --managed")
			return 3
		}
		st, err := mgr.Install(ctx)
		if errors.Is(err, service.ErrPrivilegeRequired) {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			fmt.Fprintln(os.Stderr, "  re-run as root/administrator (sudo on Linux, elevated PowerShell/terminal on Windows); the agent did not install or elevate a user fallback")
			return 4
		}
		if errors.Is(err, service.ErrUnsupported) {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
			fmt.Fprintln(os.Stderr, "run the watcher yourself instead, e.g. in a supervisor:")
			fmt.Fprintf(os.Stderr, "  %s watch\n", exe)
			return 0
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: could not install the service: "+err.Error())
			return 4
		}
		fmt.Fprintf(os.Stderr, "service installed: %s\n", st.Path)
		fmt.Fprintf(os.Stderr, "  enabled=%v running=%v platform=%s identity=%s privileged=%v managed_capable=%v\n", st.Enabled, st.Running, st.Platform, st.Identity, st.Privileged, st.ManagedCapable)
		if st.Detail != "" {
			fmt.Fprintln(os.Stderr, "  "+st.Detail)
		}
		return 0

	case "uninstall":
		if _, err := mgr.Uninstall(ctx); err != nil {
			if errors.Is(err, service.ErrUnsupported) {
				return 0
			}
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return 4
		}
		fmt.Fprintln(os.Stderr, "service removed")
		return 0

	case "start", "stop", "restart":
		var err error
		switch action {
		case "start":
			err = mgr.Start(ctx)
		case "stop":
			err = mgr.Stop(ctx)
		default:
			err = mgr.Restart(ctx)
		}
		if errors.Is(err, service.ErrUnsupported) {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
			return 0
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return 4
		}
		fmt.Fprintf(os.Stderr, "service %s: ok\n", action)
		return 0

	case "status":
		st := mgr.Current(ctx)
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(st)
			return 0
		}
		fmt.Fprintf(os.Stdout, "platform:  %s\ninstalled: %v\nenabled:   %v\nrunning:   %v\nidentity:  %s\nprivileged: %v\nmanaged_capable: %v\n", st.Platform, st.Installed, st.Enabled, st.Running, st.Identity, st.Privileged, st.ManagedCapable)
		if st.Path != "" {
			fmt.Fprintf(os.Stdout, "path:      %s\n", st.Path)
		}
		if st.Detail != "" {
			fmt.Fprintf(os.Stdout, "note:      %s\n", st.Detail)
		}
		return 0

	default:
		fmt.Fprintln(os.Stderr, "usage: clanker-guard-agent service install|uninstall|status")
		return 3
	}
}

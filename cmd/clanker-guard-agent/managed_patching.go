package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
)

// cmdManagedPatching is the explicit endpoint opt-in for administrator-approved
// managed patch operations. It changes only the local agent configuration.
func cmdManagedPatching(args []string) int {
	fs := flag.NewFlagSet("managed-patching", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "agent enrollment config path")
	if err := fs.Parse(args); err != nil {
		return agent.ExitUsage
	}
	if fs.NArg() != 1 || (fs.Arg(0) != "enable" && fs.Arg(0) != "disable" && fs.Arg(0) != "status") {
		fmt.Fprintln(os.Stderr, "usage: clanker-guard-agent managed-patching enable|disable|status [--config FILE]")
		return agent.ExitUsage
	}
	path := configPathOr(configPath)
	cfg, err := agent.LoadConfig(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return agent.ExitConfig
	}
	switch fs.Arg(0) {
	case "status":
		fmt.Printf("managed patching: %v\n", cfg.ManagedPatching)
		cap := watchPatchCapability(context.Background(), cfg, "")
		fmt.Printf("service identity: %s\nprivileged: %v\nready: %v\n", cap.ServiceIdentity, cap.Elevated, cap.Ready)
		if cap.BlockedReason != "" {
			fmt.Printf("blocked reason: %s\n", cap.BlockedReason)
		}
		fmt.Printf("adapter: %s/%s platform: %s observed_at: %s\n", cap.Adapter, cap.AdapterVersion, cap.Platform, cap.ObservedAt.UTC().Format(time.RFC3339))
		return agent.ExitOK
	case "enable":
		cfg.ManagedPatching = true
		if err := agent.SaveConfig(path, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return agent.ExitConfig
		}
		fmt.Println("managed patching enabled for this endpoint; restart the watcher/service to announce participation")
		fmt.Println("for actual install eligibility, install the explicitly privileged service as root/administrator:")
		fmt.Printf("  clanker-guard-agent service install --managed --config %q\n", path)
		fmt.Println("until then the endpoint advertises a blocked capability and remains assessment-only")
		return agent.ExitOK
	default:
		cfg.ManagedPatching = false
		if err := agent.SaveConfig(path, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return agent.ExitConfig
		}
		fmt.Println("managed patching disabled for this endpoint; restart the watcher/service to announce it")
		return agent.ExitOK
	}
}

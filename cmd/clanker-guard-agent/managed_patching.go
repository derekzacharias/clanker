package main

import (
	"flag"
	"fmt"
	"os"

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
		return agent.ExitOK
	case "enable":
		cfg.ManagedPatching = true
		if err := agent.SaveConfig(path, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "error: "+err.Error())
			return agent.ExitConfig
		}
		fmt.Println("managed patching enabled for this endpoint; restart the watcher/service to announce participation")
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

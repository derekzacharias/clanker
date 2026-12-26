package patchplan

import (
	"fmt"

	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// stageEdgeApplicationCommands adds honest manual-review guidance for the
// curated Microsoft Edge Stable x64 adapter. The actual managed deployment
// uses the same immutable manifest/preview/window/result/receipt workflow; no
// arbitrary installer URL or command arguments are generated here.
func stageEdgeApplicationCommands(plan *Plan, in Input, target string) {
	plan.Status = StatusVerified
	plan.Confidence = "high"
	plan.Platform = "windows"
	plan.Manager = winapps.EdgeManager
	plan.PackageName = winapps.EdgeDisplayName
	plan.PackageArchitecture = winapps.ArchX64
	plan.ApplicationID = winapps.AppMicrosoftEdge
	plan.ApplicationChannel = winapps.ChannelStable
	plan.Source = winapps.EdgeSource
	plan.Target = target
	plan.Restart.Required = false
	plan.Restart.Reason = ""
	plan.DryRun = []Command{}
	plan.Guidance = []Step{{
		Title:  "Apply the curated Microsoft Edge Enterprise update",
		Detail: "Approval runs the allowlisted Clanker Guard Edge adapter as the privileged service. It verifies the exact catalogued release, downloads the official Microsoft Enterprise MSI to a protected temp file, verifies SHA-256 and Authenticode, then runs the fixed silent MSI command with no arbitrary arguments.",
	}}
	plan.Preflight = []Command{{Lang: "powershell", Lines: []string{
		"Get-ItemProperty 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\*' -ErrorAction SilentlyContinue | Select-Object name,pv",
		"Get-Item 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' | Select-Object -ExpandProperty VersionInfo | Select-Object ProductVersion,CompanyName",
		"Get-Process msedge -ErrorAction SilentlyContinue | Select-Object Id,ProcessName",
		"Get-AuthenticodeSignature 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' | Select-Object Status,SignerCertificate",
	}}}
	plan.Verify = []Command{{Lang: "powershell", Lines: []string{
		"Get-Item 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' | Select-Object -ExpandProperty VersionInfo | Select-Object ProductVersion,CompanyName",
		"Get-AuthenticodeSignature 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' | Select-Object Status,SignerCertificate",
	}}}
	plan.Rollback = []Command{}
	plan.RecoveryNote = "Automated rollback is not supported for the curated Microsoft Edge adapter. Restore the VM snapshot or follow Microsoft's documented manual Enterprise MSI rollback procedure under change control; it can expose users to known security issues and may require Edge Sync for profile data."
	plan.Prerequisites = append(plan.Prerequisites,
		"Privileged Windows SYSTEM service (windows-system-task) with managed patching enabled",
		"Machine-wide Microsoft Edge Stable x64 installed; per-user, Beta, Dev and Canary installs are unsupported",
		"All Microsoft Edge browser processes closed; Clanker Guard never terminates Edge silently",
		"Trusted Microsoft Edge Enterprise delivery host reachable and curated release metadata fresh")
	plan.Warnings = append(plan.Warnings,
		"Only the exact curated Microsoft Edge Stable x64 Enterprise MSI release is supported; general WinGet/third-party application patching is not claimed.",
		"Installing updates the browser files but does not silently close a running browser; close Edge before the approved window.",
		"No automated rollback is available; plan snapshot/manual recovery before approval.")
	plan.Operational = appendUnique(plan.Operational,
		fmt.Sprintf("Curated vendor metadata: Microsoft Edge Enterprise update API; release %s; SHA-256 and Authenticode Microsoft Corporation signature are verified before the silent MSI install.", target))
	plan.Operational = appendUnique(plan.Operational, "No OS restart is expected for the Edge MSI; the user must restart the browser to use the new version. Native Microsoft Edge Update remains enabled and is not modified.")
	plan.Operational = appendUnique(plan.Operational, "Independent post-change inventory must observe Microsoft Edge at the target version before the operation receives a verification receipt.")
}

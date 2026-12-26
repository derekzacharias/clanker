package patchplan

import (
	"fmt"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// stageCommands attaches the platform adapter's deterministic guidance. Nothing
// here executes anything: every command is text for an administrator to review.
func stageCommands(plan *Plan, in Input, kind, target, kb, requiredBuild string) {
	pkg := plan.PackageName
	installed := plan.Installed
	disruptive := false
	restartRequired := false
	restartServices := []string{}
	restartReason := ""
	checkPending := false

	switch kind {
	case KindDebian:
		lang := "bash"
		plan.Status = StatusVerified
		plan.Preflight = []Command{{Lang: lang, Lines: []string{
			"id",
			"sudo -v",
			fmt.Sprintf("dpkg-query -W -f='${Version}\\n' %s", pkg),
			fmt.Sprintf("apt-cache policy %s", pkg),
		}}}
		plan.DryRun = []Command{{Lang: lang, Lines: []string{
			"sudo apt-get update",
			fmt.Sprintf("sudo apt-get --simulate install --only-upgrade %s=%s", pkg, target),
		}}}
		plan.Guidance = []Step{{
			Title:  "Install the vendor-fixed package",
			Detail: fmt.Sprintf("Upgrade only %s from the configured vendor repositories; the simulation above must show no unexpected removals.", pkg),
			Commands: []Command{{Lang: lang, Lines: []string{
				"sudo apt-get update",
				fmt.Sprintf("sudo apt-get install --only-upgrade %s=%s", pkg, target),
			}}},
		}}
		plan.Verify = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("dpkg-query -W -f='${Version}\\n' %s", pkg),
			fmt.Sprintf("apt-cache policy %s", pkg),
		}}}
		if safeVersion(installed) {
			plan.Rollback = []Command{{Lang: lang, Lines: []string{
				fmt.Sprintf("sudo apt-get install %s=%s", pkg, installed),
			}}}
			plan.RecoveryNote = fmt.Sprintf("Rollback installs the previously recorded version %s if it is still available in the configured repositories or cache. Otherwise restore the host snapshot.", installed)
		} else {
			plan.RecoveryNote = "No previously recorded version was available for a rollback command; restore the host snapshot or reinstall the previous package build."
		}
		plan.Prerequisites = append(plan.Prerequisites,
			"Root or sudo access on the host",
			fmt.Sprintf("The vendor repositories configured on this host must carry %s=%s", pkg, target))
		plan.Warnings = append(plan.Warnings,
			"If apt cannot find the exact fixed version, verify the distribution advisory and repository instead of adding an untrusted source.")

	case KindRPM:
		lang := "bash"
		plan.Status = StatusVerified
		plan.Preflight = []Command{{Lang: lang, Lines: []string{
			"id",
			"sudo -v",
			fmt.Sprintf("rpm -q %s", pkg),
			fmt.Sprintf("dnf repoquery --latest-limit 1 --qf '%%{evr}\\n' %s", pkg),
		}}}
		plan.DryRun = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("sudo dnf upgrade --assumeno %s-%s", pkg, target),
		}}}
		plan.Guidance = []Step{{
			Title:  "Install the vendor-fixed package",
			Detail: fmt.Sprintf("Review the dependency transaction in the dry run, then upgrade %s to %s from the enabled vendor repositories.", pkg, target),
			Commands: []Command{{Lang: lang, Lines: []string{
				fmt.Sprintf("sudo dnf upgrade --refresh %s-%s", pkg, target),
			}}},
		}}
		plan.Verify = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("rpm -q %s", pkg),
			fmt.Sprintf("rpm -q --changelog %s | head -40", pkg),
		}}}
		if safeVersion(installed) {
			plan.Rollback = []Command{{Lang: lang, Lines: []string{
				fmt.Sprintf("sudo dnf downgrade %s-%s", pkg, installed),
			}}}
			plan.RecoveryNote = fmt.Sprintf("Rollback downgrades to the previously recorded version %s when the repository or local RPM cache still carries it. Otherwise restore the VM snapshot.", installed)
		} else {
			plan.RecoveryNote = "No previously recorded version was available for a rollback command; restore the VM snapshot or reinstall the previous RPM build."
		}
		plan.Prerequisites = append(plan.Prerequisites,
			"Root or sudo access on the host",
			fmt.Sprintf("An enabled and trusted repository carrying %s-%s", pkg, target),
			"For RHEL, a valid subscription/repository entitlement")
		plan.Warnings = append(plan.Warnings,
			"The fixed build must be the vendor's supported backport for this major release; do not force-install an RPM from another distribution.")

	case KindAPK:
		lang := "bash"
		plan.Status = StatusVerified
		plan.Preflight = []Command{{Lang: lang, Lines: []string{
			"id",
			"sudo -v",
			fmt.Sprintf("apk info -v %s", pkg),
		}}}
		plan.DryRun = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("sudo apk add --simulate --upgrade %s=%s", pkg, target),
		}}}
		plan.Guidance = []Step{{
			Title:  "Install the vendor-fixed package",
			Detail: fmt.Sprintf("Upgrade only %s using the configured Alpine repositories.", pkg),
			Commands: []Command{{Lang: lang, Lines: []string{
				"sudo apk update",
				fmt.Sprintf("sudo apk add --upgrade %s=%s", pkg, target),
			}}},
		}}
		plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("apk info -v %s", pkg)}}}
		if safeVersion(installed) {
			plan.Rollback = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("sudo apk add %s=%s", pkg, installed)}}}
			plan.RecoveryNote = fmt.Sprintf("Rollback reinstalls the previously recorded version %s if the repository or cache has it; otherwise restore the snapshot.", installed)
		} else {
			plan.RecoveryNote = "Restore the snapshot or reinstall the previous package build."
		}
		plan.Prerequisites = append(plan.Prerequisites, "Root or sudo access on the host")
		plan.Warnings = append(plan.Warnings, "Only use the configured Alpine repositories; mixing repositories is unsupported.")

	case KindZypper:
		lang := "bash"
		plan.Status = StatusVerified
		plan.Preflight = []Command{{Lang: lang, Lines: []string{
			"id",
			"sudo -v",
			fmt.Sprintf("zypper --non-interactive info %s", pkg),
		}}}
		plan.DryRun = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("sudo zypper --non-interactive --dry-run update %s", pkg),
		}}}
		plan.Guidance = []Step{{
			Title:  "Install the vendor-fixed package",
			Detail: fmt.Sprintf("Upgrade %s through the configured SUSE repositories.", pkg),
			Commands: []Command{{Lang: lang, Lines: []string{
				"sudo zypper --non-interactive refresh",
				fmt.Sprintf("sudo zypper --non-interactive update %s", pkg),
			}}},
		}}
		plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("rpm -q %s", pkg)}}}
		plan.Prerequisites = append(plan.Prerequisites, "Root or sudo access on the host")
		plan.RecoveryNote = "Take a snapshot before applying; zypper rollback depends on the host's snapshot or transactional-update configuration."

	case KindBrew:
		lang := "bash"
		plan.Status = StatusVerified
		plan.Preflight = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("brew info %s", pkg),
			fmt.Sprintf("brew outdated --json=v2 %s", pkg),
		}}}
		plan.Guidance = []Step{{
			Title:  "Upgrade the Homebrew formula",
			Detail: fmt.Sprintf("Homebrew installs its newest formula build; confirm it meets %s before upgrading.", target),
			Commands: []Command{{Lang: lang, Lines: []string{
				"brew update",
				fmt.Sprintf("brew upgrade %s", pkg),
			}}},
		}}
		plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("brew list --versions %s", pkg)}}}
		plan.Prerequisites = append(plan.Prerequisites, "A user with Homebrew access on the host")
		plan.Warnings = append(plan.Warnings, "Homebrew does not pin an exact version; verify the installed build meets or exceeds the fixed version.")
		plan.RecoveryNote = "Keep the previous formula version or a Time Machine snapshot; use brew to reinstall the prior version if needed."

	case KindWindowsCumulative:
		lang := "powershell"
		plan.Status = StatusVerified
		plan.Platform = "windows"
		plan.Manager = "windows_update"
		checkPending = true
		restartText := strings.ToLower(in.Remediation + " " + in.EvidenceText + " " + strings.Join(evidences(in.Evidence), " "))
		if strings.Contains(restartText, "restart is required") || strings.Contains(restartText, "requires a restart") || strings.Contains(restartText, "restart required") {
			restartRequired = true
			restartReason = "Microsoft's advisory says a restart is required for this update to take effect."
		} else {
			restartReason = "Windows may require a restart after servicing; check pending reboot before and after installing."
		}
		kbLine := fmt.Sprintf("Get-HotFix -Id %s -ErrorAction SilentlyContinue", kb)
		plan.Preflight = []Command{{Lang: lang, Lines: []string{
			"Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object ProductName,DisplayVersion,CurrentBuild,UBR",
			kbLine,
			"Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'",
			"Get-PSDrive -Name C | Select-Object Used,Free",
		}}}
		plan.Guidance = []Step{{
			Title:  "Install the cumulative update",
			Detail: fmt.Sprintf("Install %s from Windows Update, or import the matching .msu from the Microsoft Update Catalog. Supersedence: the newest applicable cumulative update for this release replaces earlier rollups.", kb),
			Commands: []Command{{Lang: lang, Lines: []string{
				"# preferred: Windows Update service",
				"UsoClient StartScan",
				"UsoClient StartDownload",
				"UsoClient StartInstall",
				"# or install the downloaded Microsoft Update Catalog package:",
				fmt.Sprintf("# wusa.exe \"<path-to-%s>.msu\" /quiet /norestart", kb),
			}}},
		}}
		plan.Verify = []Command{{Lang: lang, Lines: []string{
			kbLine,
			"Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object CurrentBuild,UBR,DisplayVersion",
		}}}
		plan.RecoveryNote = "Take a VM snapshot or system restore point first. Windows servicing is not transactional and has no dry-run transaction. To roll back a problematic update, use Windows Update > Update history > Uninstall updates or DISM with the exact rollup package name confirmed by Get-WindowsPackage -Online; do not remove a security update without a tested recovery plan."
		plan.Prerequisites = append(plan.Prerequisites,
			"An elevated (administrator) PowerShell session or RDP console access",
			"Windows Update (or Microsoft Update) enabled, or the matching Microsoft Update Catalog .msu available",
			"Enough free disk space and, when required, a maintenance window for the restart")
		plan.Warnings = append(plan.Warnings, "Windows cumulative updates have no dry-run or transactional rollback. Validate in a test ring or snapshot before production.")
		if len(plan.Impact.Superseded) > 0 {
			plan.Warnings = append(plan.Warnings,
				fmt.Sprintf("%s supersedes %s for this release; installing the newer cumulative update is the supported action.", kb, strings.Join(plan.Impact.Superseded, ", ")))
		}
		plan.Operational = appendUnique(plan.Operational, "After installation, a fresh assessment is required to prove the finding is gone; the update installation itself is not proof.")
		plan.Operational = appendUnique(plan.Operational, "Known supersedence is recorded with the finding; Windows Update may offer a newer cumulative update than the one named.")

	case KindWindowsApplication:
		if plan.Manager == winapps.EdgeManager {
			stageEdgeApplicationCommands(plan, in, target)
			break
		}
		lang := "powershell"
		plan.Status = StatusReview
		plan.Confidence = "medium"
		if strings.TrimSpace(plan.Confidence) == "" {
			plan.Confidence = "medium"
		}
		plan.Platform = "windows"
		plan.Manager = "winget"
		plan.Preflight = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("Get-Package -Name '%s' -ErrorAction SilentlyContinue | Select-Object Name,Version", pkg),
			fmt.Sprintf("winget list --name '%s'", pkg),
		}}}
		plan.DryRun = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("winget show --name '%s' --version %s", pkg, target),
		}}}
		plan.Guidance = []Step{{
			Title:  "Upgrade the application",
			Detail: fmt.Sprintf("Use the vendor's supported installer, or winget when its package identifier matches the installed application. Target version: %s.", target),
			Commands: []Command{{Lang: lang, Lines: []string{
				fmt.Sprintf("winget upgrade --name '%s' --version %s --silent --accept-package-agreements --accept-source-agreements", pkg, target),
			}}},
		}}
		plan.Verify = []Command{{Lang: lang, Lines: []string{
			fmt.Sprintf("Get-Package -Name '%s' -ErrorAction SilentlyContinue | Select-Object Name,Version", pkg),
			fmt.Sprintf("winget list --name '%s'", pkg),
		}}}
		plan.Prerequisites = append(plan.Prerequisites,
			"An elevated (administrator) PowerShell session when the application is machine-wide",
			"The installed application must match the recorded product name")
		plan.Warnings = append(plan.Warnings,
			"winget package names are not unique; confirm the identifier/version before upgrading. If winget cannot match it, use the vendor's installer.")
		plan.RecoveryNote = "Restore a snapshot or use the vendor's uninstall/reinstall procedure. winget does not reliably downgrade applications."
		plan.Operational = appendUnique(plan.Operational, "Close the application before upgrading; an application upgrade is not a Windows cumulative update.")

	case KindApplication:
		lang := "bash"
		plan.Status = StatusReview
		plan.Confidence = "medium"
		plan.Platform = "application"
		switch plan.Manager {
		case "pip":
			plan.Preflight = []Command{{Lang: lang, Lines: []string{
				"python3 --version",
				fmt.Sprintf("python3 -m pip show %s", pkg),
			}}}
			plan.DryRun = []Command{{Lang: lang, Lines: []string{
				fmt.Sprintf("python3 -m pip install --dry-run --upgrade '%s==%s'", pkg, target),
			}}}
			plan.Guidance = []Step{{
				Title:  "Upgrade and redeploy the dependency",
				Detail: fmt.Sprintf("Update %s to %s in the project environment and redeploy the application; the scanner reads the deployed artifact.", pkg, target),
				Commands: []Command{{Lang: lang, Lines: []string{
					fmt.Sprintf("python3 -m pip install --upgrade '%s==%s'", pkg, target),
				}}},
			}}
			plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("python3 -m pip show %s | grep -i '^Version:'", pkg)}}}
			if safeVersion(installed) {
				plan.Rollback = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("python3 -m pip install '%s==%s'", pkg, installed)}}}
			}
			plan.Prerequisites = append(plan.Prerequisites, "Run inside the project's virtualenv or the interpreter that runs the application", "Update the project lockfile if it has one")
			plan.Warnings = append(plan.Warnings, "Rebuilding and redeploying is part of the fix, not an afterthought.")
		case "npm":
			plan.Preflight = []Command{{Lang: lang, Lines: []string{"node --version", fmt.Sprintf("npm ls %s --depth=0", pkg)}}}
			plan.DryRun = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("npm install --dry-run --save-exact %s@%s", pkg, target)}}}
			plan.Guidance = []Step{{
				Title:    "Upgrade and redeploy the dependency",
				Detail:   fmt.Sprintf("Update %s to %s, commit the lockfile, rebuild and redeploy.", pkg, target),
				Commands: []Command{{Lang: lang, Lines: []string{fmt.Sprintf("npm install --save-exact %s@%s", pkg, target)}}},
			}}
			plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("npm ls %s --depth=0", pkg)}}}
			if safeVersion(installed) {
				plan.Rollback = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("npm install --save-exact %s@%s", pkg, installed)}}}
			}
			plan.Prerequisites = append(plan.Prerequisites, "Run in the project that depends on the package", "Commit the updated lockfile")
			plan.Warnings = append(plan.Warnings, "A global install is only correct when the host genuinely runs the package globally.")
		case "gem":
			plan.Preflight = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("gem list %s --exact", pkg)}}}
			plan.Guidance = []Step{{
				Title:    "Upgrade and redeploy the dependency",
				Detail:   fmt.Sprintf("Update %s to %s and redeploy the application.", pkg, target),
				Commands: []Command{{Lang: lang, Lines: []string{fmt.Sprintf("gem update %s --version %s", pkg, target)}}},
			}}
			plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("gem list %s --exact", pkg)}}}
			if safeVersion(installed) {
				plan.Rollback = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("gem install %s --version %s", pkg, installed)}}}
			}
			plan.Prerequisites = append(plan.Prerequisites, "Prefer bundle update when the application uses Bundler")
		case "cargo":
			plan.Preflight = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("cargo tree -p %s | head -20", pkg)}}}
			plan.Guidance = []Step{{
				Title:    "Upgrade and redeploy the dependency",
				Detail:   fmt.Sprintf("Update %s to %s, rebuild and redeploy.", pkg, target),
				Commands: []Command{{Lang: lang, Lines: []string{fmt.Sprintf("cargo update -p %s --precise %s", pkg, target)}}},
			}}
			plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("cargo tree -p %s | head -5", pkg)}}}
			if safeVersion(installed) {
				plan.Rollback = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("cargo update -p %s --precise %s", pkg, installed)}}}
			}
			plan.Prerequisites = append(plan.Prerequisites, "Rebuild and redeploy after updating Cargo.lock")
		case "go":
			plan.Preflight = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("go list -m all | grep %s", pkg)}}}
			plan.Guidance = []Step{{
				Title:    "Upgrade and redeploy the dependency",
				Detail:   fmt.Sprintf("Move %s to %s, rebuild and redeploy.", pkg, target),
				Commands: []Command{{Lang: lang, Lines: []string{fmt.Sprintf("go get %s@v%s", pkg, strings.TrimPrefix(target, "v"))}}},
			}}
			plan.Verify = []Command{{Lang: lang, Lines: []string{"go list -m all | grep " + pkg}}}
			if safeVersion(installed) {
				plan.Rollback = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("go get %s@v%s", pkg, strings.TrimPrefix(installed, "v"))}}}
			}
			plan.Prerequisites = append(plan.Prerequisites, "Run in the module that depends on the package", "Rebuild and redeploy after updating go.mod")
		case "maven":
			plan.Preflight = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("mvn dependency:tree -Dincludes=%s", pkg)}}}
			plan.Guidance = []Step{{
				Title:  "Upgrade and redeploy the dependency",
				Detail: fmt.Sprintf("Set %s to %s in the project's build file (or parent BOM), rebuild and redeploy.", pkg, target),
				Commands: []Command{{Lang: lang, Lines: []string{
					fmt.Sprintf("# update the dependency version for %s to %s in pom.xml/build.gradle", pkg, target),
					"mvn -q -DskipTests package",
				}}},
			}}
			plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("mvn dependency:tree -Dincludes=%s", pkg)}}}
			plan.Prerequisites = append(plan.Prerequisites, "Maven versions are declared in the build file; there is no single shell command that upgrades a dependency safely.")
		case "nuget":
			plan.Preflight = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("dotnet list package | grep -i %s", pkg)}}}
			plan.Guidance = []Step{{
				Title:    "Upgrade and redeploy the dependency",
				Detail:   fmt.Sprintf("Update %s to %s, commit the project file, rebuild and redeploy.", pkg, target),
				Commands: []Command{{Lang: lang, Lines: []string{fmt.Sprintf("dotnet add package %s --version %s", pkg, target)}}},
			}}
			plan.Verify = []Command{{Lang: lang, Lines: []string{fmt.Sprintf("dotnet list package | grep -i %s", pkg)}}}
			plan.Prerequisites = append(plan.Prerequisites, "Run in the project directory", "Commit the updated project file")
		}
		plan.RecoveryNote = "Redeploy the previous application version and revert the lockfile/manifest change if the upgrade fails."
		plan.Prerequisites = append(plan.Prerequisites, "A tested build and deployment path with a previous version to roll back to")

	case KindContainer:
		lang := "dockerfile"
		plan.Status = StatusReview
		plan.Confidence = "medium"
		plan.Platform = "container"
		plan.Manager = "image"
		plan.Preflight = []Command{{Lang: "bash", Lines: []string{
			"# confirm the base image and package manager before rebuilding",
			"docker image inspect <image>:<tag> --format '{{json .Config}}'",
		}}}
		plan.Guidance = []Step{{
			Title:  "Rebuild the image with the fixed package",
			Detail: fmt.Sprintf("Add a build step that upgrades %s to at least %s, rebuild, push and redeploy the image. Running containers are never patched in place.", pkg, target),
			Commands: []Command{{Lang: lang, Lines: []string{
				"# in the image Dockerfile, before the application layer",
				fmt.Sprintf("RUN <base-distro package manager> install -y %s=%s", pkg, target),
			}}},
		}, {
			Title:  "Rebuild, push and redeploy",
			Detail: "Substitute the registry, tag and deployment mechanism used by your environment.",
			Commands: []Command{{Lang: "bash", Lines: []string{
				"docker build -t <registry>/<image>:<new-tag> .",
				"docker push <registry>/<image>:<new-tag>",
				"# update the deployment to the new tag and let the rollout complete",
			}}},
		}}
		plan.Verify = []Command{{Lang: "bash", Lines: []string{
			"# inspect the package inside the deployed image",
			fmt.Sprintf("docker run --rm --entrypoint <pkg-query> <registry>/<image>:<new-tag> %s", pkg),
			"# then rescan the image in Clanker Guard",
		}}}
		plan.RecoveryNote = "Keep the previous image tag: redeploying the previous tag is the rollback."
		plan.Prerequisites = append(plan.Prerequisites, "Access to the image build pipeline and registry", "A deployment that can roll back to the previous tag")
		plan.Warnings = append(plan.Warnings, "The exact package manager inside the base image is unknown here; adjust the RUN line to the base image's distribution.")
	}

	// Service and kernel requirements for package platforms.
	if kind == KindDebian || kind == KindRPM || kind == KindAPK || kind == KindZypper || kind == KindBrew {
		if kernelPackage.MatchString(pkg) {
			restartRequired = true
			disruptive = true
			restartReason = "A kernel package is installed; the running kernel changes only after a reboot."
			plan.Operational = appendUnique(plan.Operational, "The running kernel remains unchanged until the host reboots. Schedule a maintenance window and confirm the kernel version after restarting.")
		} else if servicePackage.MatchString(pkg) {
			restartServices = append(restartServices, pkg)
			restartReason = fmt.Sprintf("%s backs running services; restart the affected service or reboot for the update to take effect.", pkg)
			plan.Operational = appendUnique(plan.Operational, fmt.Sprintf("After installation, restart the service(s) backed by %s and check service health.", pkg))
		}
	}
	if kind == KindWindowsApplication && (strings.Contains(strings.ToLower(in.Remediation), "restart") || strings.Contains(strings.ToLower(in.EvidenceText), "restart")) {
		restartRequired = true
		restartReason = "The recorded advisory or installer guidance mentions a restart."
	}

	plan.Disruptive = disruptive
	plan.Restart = RestartRequirement{
		Required: restartRequired, Services: restartServices, Reason: restartReason,
		CheckPending: checkPending,
	}
	if len(plan.Preflight) > 0 {
		plan.Prerequisites = appendUnique(plan.Prerequisites, "Run the read-only preflight checks first and confirm the host matches the recorded version.")
	}
	if plan.Status == StatusVerified && plan.Confidence == "" {
		plan.Confidence = "high"
	}
}

func evidences(list []Evidence) []string {
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.Detail)
	}
	return out
}

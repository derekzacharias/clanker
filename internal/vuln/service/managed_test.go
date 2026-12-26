package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func TestLinuxManagedServiceRequiresRootAndNeverDowngrades(t *testing.T) {
	m, f, home := newManager(t, "linux")
	m.Managed = true
	m.Elevated = func() bool { return false }
	m.systemUnitDir = filepath.Join(home, "etc-systemd-system")
	if _, err := m.Install(context.Background()); !errors.Is(err, ErrPrivilegeRequired) {
		t.Fatalf("unprivileged managed install err = %v, want ErrPrivilegeRequired", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("unprivileged managed install invoked service manager: %v", f.calls)
	}
	if _, err := os.Stat(filepath.Join(m.systemUnitDir, Name+".service")); !os.IsNotExist(err) {
		t.Fatal("unprivileged managed install wrote a system unit")
	}
	if _, err := os.Stat(filepath.Join(home, ".config/systemd/user", Name+".service")); !os.IsNotExist(err) {
		t.Fatal("unprivileged managed install silently downgraded to a user unit")
	}
}

func TestLinuxManagedSystemServiceProtectsPathsAndRestartsWithoutLogin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux file mode and systemd checks are not applicable on Windows")
	}
	m, _, home := newManager(t, "linux")
	m.Managed = true
	m.Elevated = func() bool { return true }
	m.systemUnitDir = filepath.Join(home, "etc-systemd-system")
	configDir := filepath.Dir(m.ConfigPath)
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.ConfigPath, []byte(`{"server":"https://guard.example","token":"secret","agent_id":"AGT-1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(home, "clanker-guard-agent")
	if err := os.WriteFile(exePath, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.ExePath = exePath
	m.Run = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "is-enabled":
				return "enabled\n", nil
			case "is-active":
				return "active\n", nil
			}
		}
		return "", nil
	}

	status, err := m.Install(context.Background())
	if err != nil {
		t.Fatalf("managed install: %v", err)
	}
	unitPath := filepath.Join(m.systemUnitDir, Name+".service")
	unit, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--service-identity=" + patchwire.ServiceSystemdSystem,
		"ExecStart=" + exePath + " watch --config " + m.ConfigPath,
		"WantedBy=multi-user.target",
		"Restart=always",
	} {
		if !strings.Contains(string(unit), want) {
			t.Fatalf("system unit missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(string(unit), "--user") || strings.Contains(string(unit), "default.target") {
		t.Fatalf("managed unit must be a system unit:\n%s", unit)
	}
	unitInfo, err := os.Stat(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if unitInfo.Mode().Perm() != 0o644 {
		t.Fatalf("system unit mode = %o, want 644", unitInfo.Mode().Perm())
	}
	configInfo, err := os.Stat(m.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if configInfo.Mode().Perm() != 0o600 {
		t.Fatalf("managed config/token mode = %o, want 600", configInfo.Mode().Perm())
	}
	journal := agent.PatchOutcomeQueuePath(m.ConfigPath)
	journalInfo, err := os.Stat(journal)
	if err != nil {
		t.Fatalf("patch journal directory missing: %v", err)
	}
	if journalInfo.Mode().Perm() != 0o700 {
		t.Fatalf("patch journal directory mode = %o, want 700", journalInfo.Mode().Perm())
	}
	if status.Identity != patchwire.ServiceSystemdSystem || !status.Privileged || !status.ManagedCapable || !status.Running || !status.Enabled {
		t.Fatalf("managed install status = %+v", status)
	}

	// A fresh manager (simulating a reboot with no interactive session) sees
	// the enabled/running system service from the persisted unit and systemctl.
	restarted := &Manager{ExePath: m.ExePath, ConfigPath: m.ConfigPath, Home: m.Home, goos: "linux", systemdSystem: true, systemUnitDir: m.systemUnitDir, Run: m.Run}
	st := restarted.Current(context.Background())
	if !st.Installed || !st.Enabled || !st.Running || st.Identity != patchwire.ServiceSystemdSystem || !st.ManagedCapable {
		t.Fatalf("service after simulated restart = %+v", st)
	}
}

func TestLinuxUserServiceReportsNonPrivilegedIdentity(t *testing.T) {
	m, _, _ := newManager(t, "linux")
	st, err := m.Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Identity != patchwire.ServiceSystemdUser || st.Privileged || st.ManagedCapable {
		t.Fatalf("user service status = %+v", st)
	}
	unit, err := os.ReadFile(st.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "--service-identity="+patchwire.ServiceSystemdUser) {
		t.Fatalf("user unit missing identity:\n%s", unit)
	}
}

func TestWindowsManagedTaskRequiresElevation(t *testing.T) {
	m, f, _ := newManager(t, "windows")
	m.Managed = true
	m.Elevated = func() bool { return false }
	m.StartupDir = filepath.Join(t.TempDir(), "Startup")
	if _, err := m.Install(context.Background()); !errors.Is(err, ErrPrivilegeRequired) {
		t.Fatalf("unprivileged windows managed install = %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("unprivileged windows managed install ran commands: %v", f.calls)
	}
	if _, err := os.Stat(m.startupPath()); !os.IsNotExist(err) {
		t.Fatal("managed refusal wrote a Startup fallback")
	}
}

func TestWindowsManagedTaskIsProtectedMachineLevel(t *testing.T) {
	m, f, home := newManager(t, "windows")
	m.Managed = true
	m.Elevated = func() bool { return true }
	m.StartupDir = filepath.Join(home, "Startup")
	if err := os.MkdirAll(filepath.Dir(m.ConfigPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.ConfigPath, []byte(`{"server":"https://guard.example","token":"secret","agent_id":"AGT-WIN"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.out["schtasks"] = `<Task version="1.2"><Principals><UserId>S-1-5-18</UserId><LogonType>ServiceAccount</LogonType></Principals></Task>`
	status, err := m.Install(context.Background())
	if err != nil {
		t.Fatalf("windows managed install: %v", err)
	}
	var create, acl []string
	for _, call := range f.calls {
		joined := strings.Join(call, " ")
		if call[0] == "schtasks" && strings.Contains(joined, "/Create") {
			create = append(create, joined)
		}
		if call[0] == "icacls" {
			acl = append(acl, joined)
		}
	}
	if len(create) != 1 {
		t.Fatalf("managed task creates = %v", f.calls)
	}
	for _, want := range []string{"/SC ONSTART", "/RU SYSTEM", "/RL HIGHEST", "/DELAY 0000:30", "--service-identity=" + patchwire.ServiceWindowsSystemTask} {
		if !strings.Contains(create[0], want) {
			t.Fatalf("managed task create missing %q: %s", want, create[0])
		}
	}
	if strings.Contains(create[0], "ONLOGON") {
		t.Fatalf("managed task must not be logon-only: %s", create[0])
	}
	if len(acl) == 0 {
		t.Fatalf("managed install did not restrict ACLs: %v", f.calls)
	}
	aclJoined := strings.Join(acl, "\n")
	for _, want := range []string{"/inheritance:r", "*S-1-5-18:", "*S-1-5-32-544:", m.ConfigPath, agent.PatchOutcomeQueuePath(m.ConfigPath)} {
		if !strings.Contains(aclJoined, want) {
			t.Fatalf("icacls calls missing %q:\n%s", want, aclJoined)
		}
	}
	if status.Identity != patchwire.ServiceWindowsSystemTask || !status.Privileged || !status.ManagedCapable {
		t.Fatalf("windows managed status = %+v", status)
	}
}

func TestWindowsStartupFallbackDoesNotAdvertiseManagedCapability(t *testing.T) {
	m, f, home := newManager(t, "windows")
	m.StartupDir = filepath.Join(home, "Startup")
	f.fail["schtasks"] = true
	status, err := m.Install(context.Background())
	if err != nil {
		t.Fatalf("fallback install: %v", err)
	}
	if status.Identity != patchwire.ServiceWindowsStartup || status.Privileged || status.ManagedCapable {
		t.Fatalf("startup fallback status = %+v", status)
	}
	current := m.Current(context.Background())
	if current.Identity != patchwire.ServiceWindowsStartup || current.ManagedCapable {
		t.Fatalf("startup fallback current = %+v", current)
	}
}

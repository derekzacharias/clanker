package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/inventory"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/report"
	"github.com/bgdnvk/clanker/internal/vuln/scan"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// cmdWatch makes the endpoint available for scans requested from the dashboard.
//
// It holds a claim request open instead of polling on a timer: the server answers
// the held request the instant an administrator asks for a scan, so the scan
// starts immediately. The held request is also what marks the endpoint as online —
// an endpoint with no watcher is genuinely unreachable and is shown as offline.
func cmdWatch(args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	hold := fs.Duration("hold", 25*time.Second, "how long to hold each claim request open (max 30s)")
	once := fs.Bool("once", false, "claim and run at most one task, then exit")
	configPath := fs.String("config", "", "agent enrollment config path")
	lockWait := fs.Duration("lock-wait", 0, "wait up to this long for a previous watcher to exit before giving up")
	managedPatching := fs.Bool("managed-patching", false, "explicitly enable administrator-approved managed patch operations on this endpoint")
	serviceIdentity := fs.String("service-identity", "", "service identity passed by the installed system unit/task (systemd-system or windows-system-task)")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if *hold < time.Second {
		*hold = time.Second
	}
	if *hold > 30*time.Second {
		*hold = 30 * time.Second
	}

	if *configPath == "" {
		*configPath = agent.ConfigPath()
	}
	cfg, err := agent.LoadConfig(*configPath)
	if errors.Is(err, agent.ErrNotEnrolled) {
		fmt.Fprintln(os.Stderr, "error: watch needs an enrolled agent; run:")
		fmt.Fprintln(os.Stderr, "  clanker-guard-agent enroll --server URL --enroll-token TOKEN")
		return 3
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 3
	}
	if err := agent.ValidateTransport(cfg.Server, cfg.AllowInsecureHTTP); err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 3
	}
	if *lockWait < 0 {
		*lockWait = 0
	}
	unlock, err := agent.LockConfig(context.Background(), *configPath, "watch", int(*lockWait/time.Millisecond))
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot start a second watcher:", err)
		return 4
	}
	defer unlock()
	if *managedPatching && !cfg.ManagedPatching {
		cfg.ManagedPatching = true
		if err := agent.SaveConfig(*configPath, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not save managed-patching participation: "+err.Error())
		}
	}
	// A replacement watcher may acquire the lock after the previous process
	// exited without consuming its handover marker. Clear any stale marker now
	// that we own the enrollment; ConsumeRestartRequest below handles requests
	// written while this watcher is running.
	agent.ClearRestartRequest(*configPath)
	client := agent.New(cfg.Server, cfg.Token)
	// Recover durable outcomes before returning an interrupted claim to the
	// queue. A one-shot sync is never evidence of a crashed service.
	recoverInterrupted := !*once
	agent.AppendLog("watcher started (server %s, agent %s, version %s)", cfg.Server, cfg.AgentID, version)
	fmt.Fprintf(os.Stderr, "watching %s as %s — scans requested from the dashboard start immediately\n",
		cfg.Server, cfg.AgentID)
	// The watcher runs until stopped, so a console window it owns would stay on the desktop for
	// good. On Windows that window is hidden once the agent is clearly running; a console shared
	// with an operator's shell is never touched. No-op elsewhere.
	hideOwnedConsoleWindow()

	// Opt-in self-update: check the pinned release origin about once a day
	// before doing any work. A successful update replaced this binary, so the
	// process exits and the newly started watcher takes over.
	if cfg.AutoUpdate {
		if exe, err := os.Executable(); err == nil && maybeAutoUpdate(cfg, exe, *configPath) {
			return 0
		}
	}
	// Pull intelligence inside a claimed task so a slow initial download
	// cannot prevent the watcher from establishing contact.

	ctx := context.Background()
	capability := watchPatchCapability(ctx, cfg, *serviceIdentity)
	// Announce the running version as soon as the watcher starts, before
	// claiming work. An upgrade then shows the new version on the dashboard
	// immediately even when a scan is already queued; if the server is
	// unreachable the claim loop retries the announcement later.
	versionAnnounced := false
	announceCtx, announceCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := client.Checkin(announceCtx, agent.Status{State: "idle", Phase: "idle", Percent: 100, Message: "watching for work", Version: version, ManagedPatching: cfg.ManagedPatching, PatchCapability: &capability}); err == nil {
		versionAnnounced = true
	} else {
		var hostChanged *agent.HostnameChangedError
		if errors.As(err, &hostChanged) {
			announceCancel()
			return hostnameChangedExit(cfg, *configPath, hostChanged)
		}
	}
	announceCancel()
	backoff := time.Second
	for {
		if consumeRestartAndHandover(*configPath, *once) {
			return 0
		}
		// Replay before polling, including the first poll after reconnect.
		// A revoked credential is terminal for uploads as well as claims.
		var task *agent.Task
		err := flushPending(*configPath)
		if err == nil {
			err = flushPatchOutcomes(cfg, *configPath, client)
		}
		if err == nil {
			tryRequeueInterrupted(ctx, client, &recoverInterrupted)
		}
		if err == nil {
			task, err = client.ClaimTaskWait(ctx, *hold)
		}
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			// A hostname rename is terminal for this credential: the server binds
			// the identity to the enrolled hostname, so the endpoint must be
			// revoked and enrolled again under its new name.
			var hostChanged *agent.HostnameChangedError
			if errors.As(err, &hostChanged) {
				return hostnameChangedExit(cfg, *configPath, hostChanged)
			}
			// A revoked or replaced credential is terminal: the server will reject every claim
			// until this endpoint enrolls again, so looping only fills the log with the same
			// warning. Say what happened and what to run, then stop.
			var revoked *agent.RevokedError
			if errors.As(err, &revoked) {
				fmt.Fprintln(os.Stderr, "error: "+revoked.Error())
				fmt.Fprintln(os.Stderr, "this endpoint has to enroll again to reconnect; the dashboard shows the command:")
				enroll := fmt.Sprintf("  clanker-guard-agent enroll --server %s --enroll-token <token>", cfg.Server)
				if *configPath != "" {
					enroll += " --config " + *configPath
				}
				fmt.Fprintln(os.Stderr, enroll)
				return 4
			}
			var protoErr *agent.ProtocolError
			if errors.As(err, &protoErr) {
				fmt.Fprintln(os.Stderr, "error: "+protoErr.Error())
				fmt.Fprintln(os.Stderr, "upgrade the older side (agent or dashboard server) so their protocol ranges overlap, then restart the watcher")
				return 4
			}
			// Connection lost: that is exactly when the dashboard should show the
			// endpoint as unreachable, so back off quietly rather than spamming.
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
			agent.AppendLog("server unreachable: %v", err)
			if *once {
				return 4
			}
			time.Sleep(backoff)
			backoff = min(30*time.Second, 2*backoff)
			continue
		}
		backoff = time.Second
		// A successful claim cycle means the server heard us: record the
		// heartbeat so `status` and `health` can say when.
		_ = agent.RecordHeartbeatAt(*configPath, agent.Heartbeat{
			At: time.Now().UTC(), Host: cfg.Host, AgentID: cfg.AgentID, Server: cfg.Server,
		})
		// Fallback announcement when the startup check-in failed because the
		// server was unreachable: retry once the claim loop reconnects.
		if !versionAnnounced && task == nil {
			if err := client.Checkin(ctx, agent.Status{State: "idle", Phase: "idle", Percent: 100, Message: "watching for work", Version: version, ManagedPatching: cfg.ManagedPatching, PatchCapability: &capability}); err == nil {
				versionAnnounced = true
			} else {
				var hostChanged *agent.HostnameChangedError
				if errors.As(err, &hostChanged) {
					return hostnameChangedExit(cfg, *configPath, hostChanged)
				}
			}
		}
		if consumeRestartAndHandover(*configPath, *once) {
			return 0
		}
		if task != nil {
			// A task runs under a deadline so no single scan or download can
			// wedge the loop: the endpoint always comes back for work.
			taskCtx, cancel := context.WithTimeout(ctx, maxTaskDuration)
			runTaskWithIdentity(taskCtx, cfg, task, *configPath, *serviceIdentity)
			cancel()
			if *once {
				if err := flushPending(*configPath); err != nil {
					fmt.Fprintln(os.Stderr, err)
					return 4
				}
				if err := flushPatchOutcomes(cfg, *configPath, client); err != nil {
					fmt.Fprintln(os.Stderr, err)
					return 4
				}
			}
		}
		if *once {
			return 0
		}
	}
}

// hostnameChangedExit prints the one actionable message an operator needs and
// returns the terminal exit code. The server has already recorded the mismatch
// for the Fleet screen; the old credential cannot be used under the new name.
func hostnameChangedExit(cfg agent.Config, configPath string, err *agent.HostnameChangedError) int {
	fmt.Fprintln(os.Stderr, "error: "+err.Error())
	fmt.Fprintln(os.Stderr, "this machine's hostname changed; the agent must be re-enrolled. Revoke the old endpoint in Fleet, create a new enrollment token, then run:")
	enroll := fmt.Sprintf("  clanker-guard-agent enroll --server %s --enroll-token <token>", cfg.Server)
	if configPath != "" {
		enroll += " --config " + configPath
	}
	fmt.Fprintln(os.Stderr, enroll)
	agent.AppendLog("hostname changed: %v; re-enrollment required to continue", err)
	return 4
}

// restartWatcherForHandover is a seam for tests; production starts the real
// replacement watcher detached.
var restartWatcherForHandover = agent.RestartWatcherDetached

// consumeRestartAndHandover handles an update request written while this
// watcher is running. It starts the replacement binary with a lock wait, then
// returns so this process exits and releases the watch lock. The replacement
// clears the marker after acquiring the lock and requeues any claimed work.
func consumeRestartAndHandover(configPath string, once bool) bool {
	target, requested := agent.ConsumeRestartRequest(configPath)
	if !requested {
		return false
	}
	fmt.Fprintln(os.Stderr, "watcher restart requested; handing over to the new version")
	agent.AppendLog("watcher restart requested; exiting for the replacement process")
	if once {
		return true
	}
	if target == "" {
		if exe, err := os.Executable(); err == nil {
			target = strings.TrimSuffix(exe, " (deleted)")
		}
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "warning: restart requested but the replacement binary path is unknown")
		return true
	}
	if err := restartWatcherForHandover(target, configPath); err != nil {
		fmt.Fprintf(os.Stderr, "warning: restart requested but the replacement watcher did not start: %v\n", err)
		agent.AppendLog("restart handover failed: %v", err)
	}
	return true
}

// tryRequeueInterrupted retries an interrupted-task requeue until the server
// confirms it. The pending flag stays set on failure so a transient outage
// cannot silently forget the requeue and wedge the endpoint behind a stale
// running task until lease expiry.
func tryRequeueInterrupted(ctx context.Context, client *agent.Client, pending *bool) {
	if pending == nil || !*pending {
		return
	}
	if err := client.RequeueInterrupted(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not requeue interrupted work: %v\n", err)
		return
	}
	*pending = false
}

// maxTaskDuration bounds one claimed task end to end, including the
// intelligence pull. Well above a full assessment, far below "forever".
var maxTaskDuration = 90 * time.Minute

// scanRun and datasetReady are seams: production uses the real scan and the
// real dataset check; tests substitute a fixed scan result so the task handler,
// API, store and readback are the code under test.
var (
	scanRun      = scan.Run
	datasetReady = intelDatasetPresent
)

// runTask executes one claimed scan and reports the outcome. The report is
// uploaded even when the scan was incomplete, so partial evidence is kept, but
// the task only succeeds when the stored report declares complete coverage.
func runTask(ctx context.Context, cfg agent.Config, task *agent.Task, configPath string) {
	runTaskWithIdentity(ctx, cfg, task, configPath, "")
}

func runTaskWithIdentity(ctx context.Context, cfg agent.Config, task *agent.Task, configPath, serviceIdentity string) {
	if task.Kind == "patch" {
		runPatchTaskWithIdentity(ctx, cfg, task, configPath, serviceIdentity)
		return
	}
	if task.Kind == "update_refresh" {
		agent.AppendLog("task %s: starting read-only update refresh", task.ID)
		fmt.Fprintf(os.Stderr, "task %s: running read-only update refresh\n", task.ID)
		runUpdateRefreshTask(ctx, cfg, task, configPath)
		return
	}
	agent.AppendLog("task %s: starting scan", task.ID)
	fmt.Fprintf(os.Stderr, "task %s: running scan\n", task.ID)
	client := agent.New(cfg.Server, cfg.Token)
	rep, err := startReporting(configPath, false)
	if err != nil || rep == nil || rep.cfg.AgentID != cfg.AgentID || rep.cfg.Server != cfg.Server {
		failCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := client.CompleteTaskAttempt(failCtx, task.ID, task.Attempts, "failed", "agent configuration unavailable", ""); err != nil {
			agent.AppendLog("cannot report failed task %s: %v", task.ID, err)
		}
		return
	}
	rep.claim = agent.Delivery{TaskID: task.ID, Attempt: task.Attempts}
	pulseCtx, stop := context.WithCancel(ctx)
	defer stop()
	go heartbeatTask(pulseCtx, client, rep.cfg, task, configPath, 20*time.Second)
	if shouldPullIntel(rep.cfg, datasetReady()) {
		rep.progress(scan.Stage{Name: "intelligence", Percent: 1, Detail: "checking intelligence snapshot"})
		maybePullIntel(ctx, rep.cfg, configPath)
		if datasetReady() {
			rep.progress(scan.Stage{Name: "intelligence", Percent: 2, Detail: "intelligence snapshot ready"})
		} else {
			// OSV can still provide evidence. The scanner must decide coverage
			// from the actual inventory, never from a progress message.
			rep.progress(scan.Stage{Name: "intelligence", Percent: 2, Detail: "NVD unavailable, application coverage may be incomplete"})
		}
	}
	res, err := scanRun(ctx, scan.Options{
		Format:      "json",
		SkipRender:  true,
		ToolVersion: version,
		Progress:    rep.progress,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
	// A timed-out scan still has to deliver its failure.
	deliveryCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err != nil {
		rep.claim.Status, rep.claim.Note = "failed", err.Error()
		if err := rep.deliver(deliveryCtx, nil, "", os.Stderr); err != nil {
			agent.AppendLog("task %s: failure delivery: %v", task.ID, err)
		}
		return
	}
	if rep.upload(deliveryCtx, res, os.Stderr) == "" {
		agent.AppendLog("task %s: delivery unconfirmed", task.ID)
		return
	}
	printSummary(res)
	agent.AppendLog("task %s: %s", task.ID, rep.claim.Note)
}

// collectUpdateSnapshots is an injection seam for the read-only update refresh
// task. Production uses native read-only Windows WUA, Debian/Ubuntu APT or
// Rocky/RHEL DNF discovery; other platforms report unsupported honestly.
var collectUpdateSnapshots = productionCollectUpdateSnapshots

func productionCollectUpdateSnapshots(ctx context.Context, cfg agent.Config) ([]model.UpdateSnapshot, error) {
	if runtime.GOOS == "windows" {
		collector := &inventory.WindowsStateCollector{}
		snaps, err := collector.CollectUpdateSnapshots(ctx, inventory.Options{Root: "/"})
		now := time.Now().UTC()
		inst, osArch, derr := inventory.DetectEdge(ctx, nil)
		if derr != nil {
			snaps = append(snaps, model.UpdateSnapshot{
				Provider: "windows_app", Platform: "windows", Source: "edge_enterprise",
				SourceKind: "curated_vendor_catalog", Status: model.UpdateSourceUnsupported,
				Reason: "Microsoft Edge read-only detection failed: " + derr.Error(), CollectedAt: now,
			})
		} else {
			snaps = append(snaps, winapps.EdgeUpdateSnapshot(inst, osArch, winapps.Default(), now))
		}
		return snaps, err
	}
	if runtime.GOOS == "linux" {
		return inventory.CollectLinuxUpdateSnapshots(ctx)
	}
	return []model.UpdateSnapshot{{
		Provider: "agent", Platform: runtime.GOOS, Source: "agent-refresh",
		SourceKind: "unavailable", Status: model.UpdateSourceUnsupported,
		Reason:      "native available-update discovery for " + runtime.GOOS + " is not implemented (macOS application updates are outside APT/DNF/WUA scope)",
		CollectedAt: time.Now().UTC(),
	}}, nil
}

// runUpdateRefreshTask collects available-update observations independently of
// a full vulnerability assessment and delivers them through the existing
// task-bound durable report channel. It never downloads or installs anything.
func runUpdateRefreshTask(ctx context.Context, cfg agent.Config, task *agent.Task, configPath string) {
	collectorCtx, cancelCollect := context.WithTimeout(ctx, 10*time.Minute)
	snapshots, collectErr := collectUpdateSnapshots(collectorCtx, cfg)
	cancelCollect()
	if collectErr != nil && len(snapshots) == 0 {
		snapshots = []model.UpdateSnapshot{{
			Provider: "agent", Platform: runtime.GOOS, Source: "agent-refresh",
			SourceKind: "unavailable", Status: model.UpdateSourceUnreachable,
			Reason: "update refresh collection failed: " + collectErr.Error(), CollectedAt: time.Now().UTC(),
		}}
	}
	now := time.Now().UTC()
	assetOS := osName()
	rep := report.Build(report.BuildOptions{
		ToolVersion: version, Mode: "update_refresh",
		Inventory: model.Inventory{Asset: model.Asset{Hostname: cfg.Host, OS: assetOS, Arch: runtime.GOARCH}, CollectedAt: now},
		Started:   now, Finished: now, UpdateObservations: snapshots,
	})
	complete := true
	rep.Metadata.Complete = &complete
	rep.Metadata.IncompleteReasons = nil
	if collectErr != nil {
		rep.Metadata.Errors = append(rep.Metadata.Errors, "update refresh partial: "+collectErr.Error())
	}
	repObj, err := startReporting(configPath, false)
	if err != nil || repObj == nil {
		agent.AppendLog("task %s: reporting unavailable for update refresh: %v", task.ID, err)
		return
	}
	repObj.claim = agent.Delivery{TaskID: task.ID, Attempt: task.Attempts}
	deliveryCtx, cancelDelivery := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancelDelivery()
	if id := repObj.upload(deliveryCtx, scan.Result{Report: rep}, os.Stderr); id == "" {
		agent.AppendLog("task %s: update refresh delivery unconfirmed", task.ID)
		return
	}
	agent.AppendLog("task %s: update refresh delivered (%d snapshot(s))", task.ID, len(snapshots))
	fmt.Fprintf(os.Stderr, "task %s: update refresh delivered (%d snapshot(s))\n", task.ID, len(snapshots))
}

// runPatchTask executes one explicitly authorized structured patch operation.
// The endpoint must report managed-patching participation; otherwise the task
// is refused and reported failed without running any command.
func runPatchTask(ctx context.Context, cfg agent.Config, task *agent.Task, configPath string) {
	runPatchTaskWithIdentity(ctx, cfg, task, configPath, "")
}

func runPatchTaskWithIdentity(ctx context.Context, cfg agent.Config, task *agent.Task, configPath, serviceIdentity string) {
	client := agent.New(cfg.Server, cfg.Token)
	result := patchwire.Result{OperationID: "", TaskID: task.ID, Attempt: task.Attempts, Status: "failed", CompletedAt: time.Now().UTC()}
	outcomes, qerr := agent.OpenPatchOutcomeQueue(agent.PatchOutcomeQueuePath(configPath))
	if qerr != nil {
		agent.AppendLog("task %s: patch outcome queue unavailable: %v", task.ID, qerr)
	}
	// Persist every final result before sending, then delete only after the
	// server acknowledges it. A crash or lost acknowledgement is replayed by
	// flushPatchOutcomes without rerunning the installer.
	sendResult := func(res patchwire.Result) error {
		path := ""
		if outcomes != nil {
			p, err := outcomes.Enqueue(agent.Delivery{AgentID: cfg.AgentID, Server: cfg.Server},
				res.OperationID, res.AttemptID, task.ID, task.Attempts, res, time.Now().UTC())
			if err != nil {
				agent.AppendLog("task %s: persist patch outcome: %v", task.ID, err)
			} else {
				path = p
			}
		}
		var sendErr error
		for attempt := 0; attempt < 3; attempt++ {
			reportCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			sendErr = client.CompletePatchResult(reportCtx, task.ID, task.Attempts, res)
			cancel()
			if sendErr == nil {
				break
			}
			select {
			case <-ctx.Done():
				attempt = 3
			case <-time.After(time.Duration(attempt+1) * time.Second):
			}
		}
		if sendErr != nil {
			return sendErr
		}
		if path != "" && outcomes != nil {
			if err := outcomes.Remove(path); err != nil {
				agent.AppendLog("task %s: remove acknowledged patch outcome: %v", task.ID, err)
			}
		}
		return nil
	}
	fail := func(note string) {
		result.Note = note
		result.Healthy = false
		if err := sendResult(result); err != nil {
			agent.AppendLog("task %s: patch failure delivery: %v", task.ID, err)
		}
	}
	if !cfg.ManagedPatching {
		fail("this endpoint has not explicitly enabled managed patching")
		return
	}
	if task.Patch == nil {
		fail("patch task is missing its authorized operation")
		return
	}
	op := *task.Patch
	result.OperationID = op.ID
	result.AttemptID = op.AttemptID
	agent.AppendLog("task %s: starting managed operation %s (%s %s)", task.ID, op.ID, op.Kind, op.Manager)
	pulseCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pulseCtx.Done():
				return
			case <-ticker.C:
				ping, cancel := context.WithTimeout(pulseCtx, 5*time.Second)
				_ = client.Checkin(ping, agent.Status{
					State: agentStateScanning, TaskID: task.ID, Attempt: task.Attempts, Heartbeat: true,
					ManagedPatching: cfg.ManagedPatching,
				})
				cancel()
			}
		}
	}()
	res := agent.RunPatchOperation(ctx, op, agent.PatchOptions{
		ExpectedAgentID: cfg.AgentID,
		CapabilityProbe: func(probeCtx context.Context, _ patchwire.Operation) patchwire.PatchCapability {
			// Always re-probe immediately before an installer runs; a stale
			// check-in capability is never sufficient authorization.
			return watchPatchCapability(probeCtx, cfg, serviceIdentity)
		},
	})
	res.OperationID, res.AttemptID, res.TaskID, res.Attempt = op.ID, op.AttemptID, task.ID, task.Attempts
	if res.CompletedAt.IsZero() {
		res.CompletedAt = time.Now().UTC()
	}
	if sendErr := sendResult(res); sendErr != nil {
		agent.AppendLog("task %s: patch result delivery: %v", task.ID, sendErr)
		return
	}
	agent.AppendLog("task %s: managed operation %s %s: %s", task.ID, op.ID, res.Status, res.Note)
	fmt.Fprintf(os.Stderr, "task %s: managed operation %s %s\n", task.ID, op.ID, res.Status)
	// Automatic reboot is off by default and only possible when the approved
	// operation explicitly allowed it, the installer completed inside its window
	// and the authorization is still valid at restart time. The result is always
	// delivered before any restart decision.
	if agent.CanAutoReboot(op, res, cfg.AgentID, time.Now().UTC()) {
		rebootWithFixedCommand(ctx)
	} else if res.Status == "done" && res.RestartPending && op.AllowReboot {
		agent.AppendLog("task %s: automatic reboot withheld: approved window ended or authorization is invalid", task.ID)
	}
}

func rebootWithFixedCommand(ctx context.Context) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "shutdown.exe", "/r", "/t", "30", "/c", "Clanker Guard managed patch reboot")
	} else {
		cmd = exec.CommandContext(ctx, "shutdown", "-r", "+1")
	}
	if err := cmd.Run(); err != nil {
		agent.AppendLog("managed reboot command failed: %v", err)
	} else {
		agent.AppendLog("managed reboot scheduled by approved reboot policy")
	}
}

// shouldPullIntel decides whether the watcher refreshes the intelligence
// cache: the explicit opt-in, or a rescue pull when the dataset is missing.
func shouldPullIntel(cfg agent.Config, datasetPresent bool) bool {
	return cfg.PullIntel || !datasetPresent
}

// versionAnnounced marks that this process has told the server which binary
// version it runs. It changes only when the binary is replaced, so announcing
// once per process start is enough.
var versionAnnounced = false

// intelDatasetPresent reports whether the per-user intelligence cache holds a
// usable dataset. The file existing is NOT enough: a first scan creates an
// empty cache database, and checking only for the file meant the rescue pull
// never fired afterwards and every scan matched against nothing.
func intelDatasetPresent() bool {
	present, err := intelDatasetPresentAt(scan.DefaultCachePath())
	return err == nil && present
}

func intelDatasetPresentAt(cachePath string) (bool, error) {
	st, err := intel.OpenStore(cachePath)
	if err != nil {
		return false, err
	}
	defer st.Close()
	if err := nvd.EnsureSchema(st.DB()); err != nil {
		return false, err
	}
	_, usable, err := nvd.NewStore(st.DB()).UsableCVEs(context.Background())
	return usable, err
}

// flushPatchOutcomes drains durable final patch results after a reconnect or
// restart. Items are deleted only after authoritative server acknowledgement.
func flushPatchOutcomes(cfg agent.Config, path string, client *agent.Client) error {
	q, err := agent.OpenPatchOutcomeQueue(agent.PatchOutcomeQueuePath(path))
	if err != nil {
		return err
	}
	items, err := q.List()
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.AgentID != "" && cfg.AgentID != "" && !strings.EqualFold(item.AgentID, cfg.AgentID) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := client.CompletePatchResult(ctx, item.TaskID, item.TaskAttempt, item.Result)
		cancel()
		if err != nil {
			return err
		}
		if err := q.Remove(item.Path); err != nil {
			return err
		}
	}
	return nil
}

func flushPending(path string) error {
	rep, err := startReporting(path, false)
	if err != nil {
		return err
	}
	if rep == nil {
		return agent.ErrNotEnrolled
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return rep.flushQueue(ctx, os.Stderr)
}

func heartbeatTask(ctx context.Context, client *agent.Client, cfg agent.Config, task *agent.Task, path string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ping, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := client.Checkin(ping, agent.Status{
				State: agentStateScanning, TaskID: task.ID, Attempt: task.Attempts, Heartbeat: true,
				ManagedPatching: cfg.ManagedPatching,
			})
			cancel()
			if err == nil {
				_ = agent.RecordHeartbeatAt(path, agent.Heartbeat{At: time.Now().UTC(), Host: cfg.Host, AgentID: cfg.AgentID, Server: cfg.Server})
			} else if ctx.Err() == nil {
				agent.AppendLog("task %s heartbeat: %v", task.ID, err)
			}
		}
	}
}

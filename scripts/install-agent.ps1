# install-agent.ps1 — install clanker-guard-agent on Windows with hash verification.
#
#   iwr <base-url>/install-agent.ps1 -UseBasicParsing | iex
#   # or, with parameters:
#   .\install-agent.ps1 -Version 0.1.0 -BaseUrl https://github.com/derekzacharias/clanker-guard-agent/releases/download
#
# Security properties:
#   * The artifact is verified against its published SHA-256 before it is used.
#   * With -Server the agent enrolls, reports only to that server, and installs a
#     background task so the dashboard can ask it for scans (-NoService opts out).
#   * With -AutoUpdate the agent checks the signed release origin about once a
#     day and replaces itself when a newer verified version exists.
#   * With -PullIntel the agent replaces its intelligence cache with the
#     enrolled server's verified snapshot when the local dataset is missing or
#     older than a week.
#   * The bin directory is added to the user PATH so `clanker-guard-agent ...`
#     works in new shells (-NoPath opts out).
#   * Uninstall with: clanker-guard-agent uninstall --yes

[CmdletBinding()]
param(
    [string]$Version = $env:CLANKER_GUARD_VERSION,
    [string]$BaseUrl = $(if ($env:CLANKER_GUARD_BASE_URL) { $env:CLANKER_GUARD_BASE_URL } else { "https://github.com/derekzacharias/clanker-guard-agent/releases/download" }),
    [string]$BinDir = $(if ($env:CLANKER_GUARD_BIN_DIR) { $env:CLANKER_GUARD_BIN_DIR } else { Join-Path $env:LOCALAPPDATA "clanker-guard\bin" }),
    [string]$Server = $env:CLANKER_GUARD_SERVER,
    [string]$EnrollToken = $env:CLANKER_GUARD_ENROLL_TOKEN,
    [switch]$AutoUpdate,
    [switch]$PullIntel,
    [switch]$Scan,
    [switch]$NoScan,
    [switch]$Watch,
    [switch]$NoService,
    [switch]$NoPath
)

$ErrorActionPreference = "Stop"

if (-not $Version) {
    throw "A release version is required: -Version 0.1.0 (or set CLANKER_GUARD_VERSION)"
}

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    default { throw "Unsupported architecture: $($env:PROCESSOR_ARCHITECTURE)" }
}
$artifact = "clanker-guard-agent_windows_${arch}.exe"

# --- progress helpers -------------------------------------------------------
# Every stage prints [n/6] so an admin always knows what is happening and what
# comes next; the download shows real byte progress. PowerShell 5.1-safe.
$script:Stage = 0
# download, verify, install + enroll? + service? + done
$script:StageTotal = 4 + $(if ($Server) { 1 } else { 0 }) + $(if ($Server -and -not $NoService) { 1 } else { 0 })
function Write-Stage {
    param([string]$Text)
    $script:Stage++
    Write-Host ("[{0}/{1}] {2}" -f $script:Stage, $script:StageTotal, $Text) -ForegroundColor Cyan
}

function Download-File {
    param([string]$Uri, [string]$OutFile, [string]$Label)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $req = [System.Net.HttpWebRequest]::Create($Uri)
    $req.Timeout = 120000
    $resp = $req.GetResponse()
    $total = $resp.ContentLength
    $in = $resp.GetResponseStream()
    $out = [System.IO.File]::Create($OutFile)
    $buf = New-Object byte[] 65536
    $done = 0
    try {
        while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
            $out.Write($buf, 0, $n)
            $done += $n
            if ($total -gt 0) {
                $pct = [int](100 * $done / $total)
                $status = "{0:N1} MB of {1:N1} MB" -f ($done / 1MB), ($total / 1MB)
                Write-Progress -Activity $Label -Status $status -PercentComplete $pct
            }
        }
    } finally {
        $out.Close()
        $in.Close()
        Write-Progress -Activity $Label -Completed
    }
}

if ($BaseUrl -like "https://github.com/*/releases/download") {
    $urlBase = "$BaseUrl/v$Version"
} else {
    $urlBase = $BaseUrl
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("clanker-guard-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
    $artifactPath = Join-Path $work $artifact
    $shaPath = "$artifactPath.sha256"

    Write-Host "clanker-guard-agent $Version (windows/$arch)"
    Write-Stage "downloading the agent ($urlBase/$artifact)"
    Download-File -Uri "$urlBase/$artifact" -OutFile $artifactPath -Label "Downloading clanker-guard-agent $Version"
    Write-Stage "verifying the release checksum"
    try {
        Invoke-WebRequest -Uri "$urlBase/$artifact.sha256" -OutFile $shaPath -UseBasicParsing
    } catch {
        # fall back to the aggregate checksum file
        $sumsPath = Join-Path $work "SHA256SUMS"
        Invoke-WebRequest -Uri "$urlBase/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing
        $shaPath = $sumsPath
    }

    $lines = Get-Content $shaPath
    $expected = $null
    foreach ($line in $lines) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2 -and $parts[1].Trim() -eq $artifact) { $expected = $parts[0]; break }
    }
    if (-not $expected) { $expected = ($lines | Select-Object -First 1).Split(' ')[0] }
    if (-not $expected) { throw "No SHA-256 checksum published for $artifact; refusing to install." }

    $actual = (Get-FileHash -Path $artifactPath -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected.ToLower()) {
        throw "SHA-256 mismatch for $artifact (expected $expected, got $actual). Refusing to install."
    }
    Write-Host "  verified SHA-256 $actual"

    Write-Stage "installing to $BinDir"
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $dest = Join-Path $BinDir "clanker-guard-agent.exe"
    # Windows locks a running executable, so an upgrade over an installed
    # agent must stop the running processes first. The service install at
    # the end of this script starts everything again, so an upgrade reads
    # as one operation: stop, replace, restart.
    if (Test-Path $dest) {
        try {
            Copy-Item -Path $artifactPath -Destination $dest -Force -ErrorAction Stop
        } catch {
            Write-Host "the running agent locks $dest; stopping it to complete the upgrade"
            Get-Process -Name clanker-guard-agent -ErrorAction SilentlyContinue |
                Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 700
            Copy-Item -Path $artifactPath -Destination $dest -Force
        }
    } else {
        Copy-Item -Path $artifactPath -Destination $dest -Force
    }

    Write-Host "installed: $dest"
    # Short command: cgagent <args> works in cmd and PowerShell once the bin
    # directory is on PATH. A .cmd shim forwards every argument untouched.
    $cgagentShim = Join-Path $BinDir "cgagent.cmd"
    $shimContent = '@"%~dp0clanker-guard-agent.exe" %*'
    Set-Content -Path $cgagentShim -Value $shimContent -Encoding ascii
    Write-Host "shortcut: cgagent (same as clanker-guard-agent)"
    & $dest version

    if (-not $NoPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if ($userPath -notlike "*$BinDir*") {
            [Environment]::SetEnvironmentVariable("Path", "$userPath;$BinDir", "User")
            Write-Host ""
        Write-Host "added $BinDir to the user PATH."
        Write-Host "  NEW windows find clanker-guard-agent automatically."
        Write-Host "  THIS window can use it right away with:"
        Write-Host "    & `"$dest`" status"
        }
    } else {
        Write-Host "note: $BinDir is not on your PATH (-NoPath); use the full path or add it yourself"
    }

    $report = $false
    if ($Server) {
        if (-not $EnrollToken) {
            throw "-Server needs -EnrollToken (Settings -> Agents shows both)"
        }
        Write-Host ""
        Write-Stage "enrolling with $Server"
        Write-Host "  findings and status will be sent to that server only; nothing to a third party"
        $enrollArgs = @("--server", $Server, "--enroll-token", $EnrollToken)
        if ($AutoUpdate) { $enrollArgs += "--auto-update" }
        if ($PullIntel) { $enrollArgs += "--pull-intel" }
        & $dest enroll @enrollArgs
        if ($LASTEXITCODE -ne 0) {
            throw "enrollment failed; the agent is installed but not reporting"
        }
        $report = $true
    }

    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  cgagent scan --local --format json --output findings.json"
    Write-Host "  cgagent feeds update --with-osv"
    Write-Host "  cgagent status"
    Write-Host "  cgagent uninstall --yes"

    if (($Scan -or ($report -and -not $NoScan))) {
        Write-Host ""
        & $dest scan --local
    }

    if ($Watch) {
        if (-not $report) {
            throw "-Watch needs -Server and -EnrollToken (the agent must be enrolled to receive scans)"
        }
        Write-Host ""
        Write-Host "staying available: clanker-guard-agent watch (foreground)"
        & $dest watch
    } elseif ($report -and -not $NoService) {
        Write-Host ""
        Write-Stage "installing the background service (scheduled task at logon)"
        & $dest service install
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "could not install a service; this endpoint stays offline until you run: $dest watch"
        }
    } elseif ($report) {
        Write-Host ""
        Write-Warning "no service installed (-NoService); this endpoint is reachable only while you run: $dest watch"
    }

    Write-Host ""
    Write-Stage "installation complete"
    Write-Host "  The dashboard shows this endpoint after its first check-in, usually"
    Write-Host "  within a minute. Watch progress any time with:"
    Write-Host "    clanker-guard-agent logs"
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

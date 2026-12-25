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
#   * Updating an already-enrolled endpoint with no -Server refreshes and restarts
#     the background service on the new binary immediately (no reboot needed).
#   * Installation does not wait for an assessment by default. -Scan explicitly
#     requests a foreground assessment after service setup. -NoScan wins if both are set.
#   * With -AutoUpdate the agent checks the signed release origin about once a
#     day and replaces itself when a newer verified version exists.
#   * With -PullIntel the agent replaces its intelligence cache with the
#     enrolled server's verified snapshot when the local dataset is missing or
#     older than a week.
#   * The bin directory is added to the user PATH so `clanker-guard-agent ...`
#     works in new shells (-NoPath opts out).
#   * -Managed explicitly installs the privileged SYSTEM machine task (requires an
#     elevated PowerShell session and prior managed-patching opt-in); it never
#     auto-elevates an existing scan-only installation.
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
    [switch]$Managed,
    [switch]$NoPath
)

$ErrorActionPreference = "Stop"

if (-not $Version) {
    throw "A release version is required: -Version 0.1.0 (or set CLANKER_GUARD_VERSION)"
}
if ($Managed) {
    if ($NoService -or $Watch) { throw "-Managed requires the installed background service (remove -NoService/-Watch)" }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "-Managed installs the privileged SYSTEM machine task and requires an elevated PowerShell session"
    }
}

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    default { throw "Unsupported architecture: $($env:PROCESSOR_ARCHITECTURE)" }
}
$artifact = "clanker-guard-agent_windows_${arch}.exe"

# --- progress helpers -------------------------------------------------------
# Count only the operations selected for this install. PowerShell 5.1-safe.
$script:Stage = 0
# Pinned release key. The same Ed25519 key is pinned in install-agent.sh.
# Windows verifies the raw SHA256SUMS.sig in-process with the pinned key: the
# built-in OpenSSH on Windows Server 2019 is 7.7 and has no `ssh-keygen -Y`
# SSHSIG verifier, so relying on it broke Server 2019 installs. The manifest is
# verified before any artifact checksum is trusted, on every supported Windows
# version, with no OpenSSH dependency.
$SigningPubKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHXWpN5vI8O6o81KXsjq6IFqxT+jcbheTB7+w4+en6sf'
$runScan = $Scan -and -not $NoScan
$installService = $Server -and -not $Watch -and -not $NoService
$script:StageTotal = 4  # download, verify, install, done
if ($Server) { $script:StageTotal++ }
if ($runScan) { $script:StageTotal++ }
if ($installService) { $script:StageTotal++ }
function Write-Stage {
    param([string]$Text)
    $script:Stage++
    Write-Host ("[{0}/{1}] {2}" -f $script:Stage, $script:StageTotal, $Text) -ForegroundColor Cyan
}

function Write-NextSteps {
    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  cgagent scan --local --format json --output findings.json"
    Write-Host "  cgagent feeds update --with-osv"
    Write-Host "  cgagent status"
    Write-Host "  cgagent uninstall --yes"
}

function Complete-AgentInstall {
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

    $serviceArgs = @("service", "install")
    if ($Managed) { $serviceArgs += "--managed" }

    if ($Watch -and -not $report) {
        throw "-Watch needs -Server and -EnrollToken (the agent must be enrolled to receive scans)"
    }

    if ($installService) {
        Write-Host ""
        Write-Stage "installing the background service"
        & $dest @serviceArgs
        if ($LASTEXITCODE -ne 0) {
            throw "the agent is enrolled but the background service could not be installed"
        }
    } elseif ($report -and -not $Watch) {
        Write-Host ""
        Write-Warning "no service installed (-NoService); this endpoint is reachable only while you run: $dest watch"
    }

    # Upgrading an already-enrolled endpoint with the installer (no -Server) must
    # refresh the service registration AND restart it on the new binary. Without
    # this, the old watcher keeps running the previous build until the next logon
    # (or a scheduled task created by an older installer launches the console
    # binary directly, bringing back the visible terminal window).
    $refreshedService = $false
    if (-not $Server -and -not $NoService -and -not $Watch) {
        $existingConfig = Join-Path $env:APPDATA "clanker-guard\agent.json"
        if (Test-Path $existingConfig) {
            $svcInfo = $null
            try {
                $svcRaw = & $dest service status --json 2>$null
                if ($LASTEXITCODE -eq 0 -and $svcRaw) {
                    $svcInfo = ($svcRaw -join "`n") | ConvertFrom-Json
                }
            } catch {
                $svcInfo = $null
            }
            Write-Host ""
            if ($svcInfo -and $svcInfo.installed) {
                Write-Host "refreshing and restarting the background service"
            } else {
                Write-Host "installing the background service for the updated agent"
            }
            & $dest @serviceArgs
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "the agent was updated but the background service could not be restarted"
            } else {
                $refreshedService = $true
            }
        }
    }

    if ($runScan) {
        Write-Host ""
        Write-Stage "running the requested local scan"
        Write-Host "  Keep this window open. The scan may take several minutes without console output."
        & $dest scan --local
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "The requested scan exited with code $LASTEXITCODE."
        }
    }

    Write-Host ""
    Write-Stage "installation complete"
    if ($installService -or $Watch -or $refreshedService) {
        Write-Host "  Check the first heartbeat with: cgagent health"
    }
    Write-NextSteps

    if ($Watch) {
        Write-Host ""
        Write-Host "staying available: clanker-guard-agent watch (foreground)"
        & $dest watch
    }
}

$script:Ed25519TypeSource = @'
using System;
using System.Numerics;
using System.Security.Cryptography;

public static class ClankerReleaseVerify
{
    private static readonly BigInteger P;
    private static readonly BigInteger L;
    private static readonly BigInteger D;
    private static readonly BigInteger I;
    private static readonly Point BasePoint;

    private sealed class Point
    {
        public BigInteger X, Y, Z, T;
        public Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t)
        {
            X = x; Y = y; Z = z; T = t;
        }
    }

    static ClankerReleaseVerify()
    {
        P = (BigInteger.One << 255) - 19;
        L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        D = Mod(BigInteger.Parse("-121665") * Inv(121666));
        I = BigInteger.ModPow(new BigInteger(2), (P - 1) / 4, P);
        Point bp;
        if (!Lift(Mod(new BigInteger(4) * Inv(5)), 0, out bp))
        {
            throw new Exception("invalid Ed25519 base point");
        }
        BasePoint = bp;
    }

    private static BigInteger Mod(BigInteger a)
    {
        a = a % P;
        if (a < 0) a += P;
        return a;
    }

    private static BigInteger Mul(BigInteger a, BigInteger b)
    {
        return Mod(a * b);
    }

    private static BigInteger Inv(BigInteger a)
    {
        return BigInteger.ModPow(Mod(a), P - 2, P);
    }

    private static BigInteger FromLittleEndian(byte[] bytes)
    {
        byte[] tmp = new byte[bytes.Length + 1];
        Array.Copy(bytes, tmp, bytes.Length);
        return new BigInteger(tmp);
    }

    private static byte[] ToLittleEndian32(BigInteger v)
    {
        byte[] raw = v.ToByteArray();
        byte[] outb = new byte[32];
        int n = raw.Length < 32 ? raw.Length : 32;
        Array.Copy(raw, outb, n);
        return outb;
    }

    private static bool Sqrt(BigInteger a, out BigInteger root)
    {
        a = Mod(a);
        BigInteger x = BigInteger.ModPow(a, (P + 3) / 8, P);
        if (Mod(x * x) != a) x = Mod(x * I);
        if (Mod(x * x) != a)
        {
            root = BigInteger.Zero;
            return false;
        }
        root = x;
        return true;
    }

    private static bool Lift(BigInteger y, int sign, out Point result)
    {
        result = null;
        if (y < 0 || y >= P) return false;
        BigInteger y2 = Mod(y * y);
        BigInteger u = Mod(y2 - 1);
        BigInteger v = Mod(D * y2 + 1);
        BigInteger x;
        if (!Sqrt(Mul(u, Inv(v)), out x)) return false;
        if (x == 0 && sign == 1) return false;
        if ((int)(x & 1) != sign) x = P - x;
        if (x < 0 || x >= P) return false;
        result = new Point(x, y, BigInteger.One, Mul(x, y));
        return true;
    }

    private static Point Decode(byte[] enc)
    {
        if (enc == null || enc.Length != 32) return null;
        byte[] yb = new byte[32];
        Array.Copy(enc, yb, 32);
        int sign = (yb[31] >> 7) & 1;
        yb[31] = (byte)(yb[31] & 0x7f);
        Point p;
        if (!Lift(FromLittleEndian(yb), sign, out p)) return null;
        return p;
    }

    private static Point Add(Point p1, Point p2)
    {
        BigInteger A = Mul(Mod(p1.Y - p1.X), Mod(p2.Y - p2.X));
        BigInteger B = Mul(Mod(p1.Y + p1.X), Mod(p2.Y + p2.X));
        BigInteger C = Mul(Mul(p1.T, p2.T), Mod(new BigInteger(2) * D));
        BigInteger Dd = Mul(Mul(p1.Z, p2.Z), new BigInteger(2));
        BigInteger E = Mod(B - A);
        BigInteger F = Mod(Dd - C);
        BigInteger G = Mod(Dd + C);
        BigInteger H = Mod(B + A);
        return new Point(Mul(E, F), Mul(G, H), Mul(F, G), Mul(E, H));
    }

    private static Point Double(Point p)
    {
        BigInteger A = Mul(p.X, p.X);
        BigInteger B = Mul(p.Y, p.Y);
        BigInteger C = Mul(new BigInteger(2), Mul(p.Z, p.Z));
        BigInteger H = Mod(A + B);
        BigInteger s = Mod(p.X + p.Y);
        BigInteger E = Mod(H - Mul(s, s));
        BigInteger G = Mod(A - B);
        BigInteger F = Mod(C + G);
        return new Point(Mul(E, F), Mul(G, H), Mul(F, G), Mul(E, H));
    }

    private static Point ScalarMult(byte[] scalar, Point p)
    {
        Point result = new Point(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        Point addend = p;
        for (int i = 0; i < 256; i++)
        {
            if (((scalar[i >> 3] >> (i & 7)) & 1) != 0)
            {
                result = Add(result, addend);
            }
            addend = Double(addend);
        }
        return result;
    }

    private static bool Same(Point a, Point b)
    {
        return Mod(a.X * b.Z - b.X * a.Z) == 0 && Mod(a.Y * b.Z - b.Y * a.Z) == 0;
    }

    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey == null || publicKey.Length != 32) return false;
        if (message == null) return false;
        if (signature == null || signature.Length != 64) return false;
        Point A = Decode(publicKey);
        if (A == null) return false;
        byte[] rBytes = new byte[32];
        byte[] sBytes = new byte[32];
        Array.Copy(signature, 0, rBytes, 0, 32);
        Array.Copy(signature, 32, sBytes, 0, 32);
        BigInteger S = FromLittleEndian(sBytes);
        if (S < 0 || S >= L) return false;
        Point R = Decode(rBytes);
        if (R == null) return false;
        byte[] all = new byte[32 + 32 + message.Length];
        Array.Copy(rBytes, 0, all, 0, 32);
        Array.Copy(publicKey, 0, all, 32, 32);
        Array.Copy(message, 0, all, 64, message.Length);
        byte[] hash;
        using (SHA512 sha = SHA512.Create())
        {
            hash = sha.ComputeHash(all);
        }
        BigInteger k = FromLittleEndian(hash) % L;
        byte[] kBytes = ToLittleEndian32(k);
        Point SB = ScalarMult(sBytes, BasePoint);
        Point kA = ScalarMult(kBytes, A);
        return Same(SB, Add(R, kA));
    }
}
'@

function Initialize-ReleaseVerifier {
    if ('ClankerReleaseVerify' -as [type]) { return }
    $numericAssembly = $null
    try {
        Add-Type -AssemblyName System.Numerics -ErrorAction Stop
    } catch {
    }
    try {
        $numericAssembly = [System.Numerics.BigInteger].Assembly.Location
    } catch {
        $numericAssembly = $null
    }
    $attempts = @()
    if ($numericAssembly) {
        $attempts += ,@('-ReferencedAssemblies', $numericAssembly)
    }
    $attempts += ,@('-ReferencedAssemblies', 'System.Numerics')
    $attempts += ,@()
    $lastError = $null
    foreach ($extra in $attempts) {
        try {
            $params = @{
                TypeDefinition = $script:Ed25519TypeSource
                Language = 'CSharp'
                ErrorAction = 'Stop'
            }
            if ($extra.Count -gt 0) {
                $params['ReferencedAssemblies'] = $extra[1]
            }
            Add-Type @params
            return
        } catch {
            $lastError = $_
        }
    }
    throw ("could not load the built-in Ed25519 release verifier: " + $lastError)
}

function Get-Ed25519RawPublicKey {
    param([string]$SshPublicKey)
    $parts = @($SshPublicKey.Trim() -split '\s+')
    if ($parts.Count -lt 2 -or $parts[0] -ne 'ssh-ed25519') {
        throw 'pinned release key is not an ssh-ed25519 key'
    }
    $blob = [Convert]::FromBase64String($parts[1])
    if ($blob.Length -lt 8) { throw 'pinned release key is truncated' }
    $algLen = ([int]$blob[0] -shl 24) -bor ([int]$blob[1] -shl 16) -bor ([int]$blob[2] -shl 8) -bor [int]$blob[3]
    if ($algLen -ne 11) { throw 'pinned release key has an unexpected algorithm length' }
    $alg = [System.Text.Encoding]::ASCII.GetString($blob, 4, $algLen)
    if ($alg -ne 'ssh-ed25519') { throw 'pinned release key has an unexpected algorithm' }
    $keyLenOffset = 4 + $algLen
    if ($blob.Length -lt $keyLenOffset + 4) { throw 'pinned release key is truncated' }
    $keyLen = ([int]$blob[$keyLenOffset] -shl 24) -bor ([int]$blob[$keyLenOffset + 1] -shl 16) -bor ([int]$blob[$keyLenOffset + 2] -shl 8) -bor [int]$blob[$keyLenOffset + 3]
    if ($keyLen -ne 32 -or $blob.Length -ne $keyLenOffset + 4 + 32) {
        throw 'pinned release key does not contain a 32-byte Ed25519 key'
    }
    $raw = New-Object byte[] 32
    [Array]::Copy($blob, $keyLenOffset + 4, $raw, 0, 32)
    return $raw
}

function Test-ManifestSignature {
    param([string]$ManifestPath, [string]$SignaturePath)
    try {
        Initialize-ReleaseVerifier
        $publicKey = Get-Ed25519RawPublicKey $SigningPubKey
        $message = [System.IO.File]::ReadAllBytes($ManifestPath)
        $signature = [System.IO.File]::ReadAllBytes($SignaturePath)
        if ([ClankerReleaseVerify]::Verify($publicKey, $message, $signature)) {
            $script:SignatureVerifyDetail = ""
            return $true
        }
        $script:SignatureVerifyDetail = "signature does not match the pinned Ed25519 release key"
        return $false
    } catch {
        $script:SignatureVerifyDetail = "verifier error: $($_.Exception.Message)"
        Write-Verbose ("signature verification output: " + $script:SignatureVerifyDetail)
        return $false
    }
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
    # Trust order: the signed aggregate manifest is the only source of truth.
    # A per-artifact checksum beside an unsigned manifest could be swapped together
    # with the artifact, so the signed manifest is required and verified first.
    $sumsPath = Join-Path $work "SHA256SUMS"
    $rawSigPath = Join-Path $work "SHA256SUMS.sig"
    try {
        Invoke-WebRequest -Uri "$urlBase/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing
        Invoke-WebRequest -Uri "$urlBase/SHA256SUMS.sig" -OutFile $rawSigPath -UseBasicParsing
    } catch {
        throw "Release signature files are missing for $urlBase; refusing to install an unverified release."
    }
    if (-not (Test-ManifestSignature -ManifestPath $sumsPath -SignaturePath $rawSigPath)) {
        throw "Release manifest signature verification failed for $urlBase/SHA256SUMS.sig (pinned key mismatch or tampered manifest): $script:SignatureVerifyDetail; refusing to install."
    }
    Write-Host "  verified release signature (Ed25519)"
    $shaPath = $sumsPath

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

    Complete-AgentInstall
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

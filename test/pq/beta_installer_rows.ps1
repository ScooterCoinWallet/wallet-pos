#Requires -Version 7
<##
Extract (never execute) the 0.20.1 and beta NSIS installers and test their
payloads with explicit synthetic regtest data directories. Every row requires
a fresh workdir. No GUI, uninstaller, registry key, Start-menu entry, default
data directory, or existing installation is used.
##>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('I1', 'I2', 'I3')]
    [string]$Row,

    [Parameter(Mandatory = $true)]
    [string]$Repository,

    [Parameter(Mandatory = $true)]
    [string]$Workdir,

    [string]$BetaInstaller,
    [string]$BetaZip,
    [string]$OldInstaller,
    [string]$OldNsisTemplate,
    [string]$BetaNsisTemplate,
    [string]$BetaGeneratedNsis,
    [string]$SevenZip = 'C:\Program Files\7-Zip\7z.exe',
    [string]$Python = 'python',

    [ValidateSet('none', 'payload', 'pe', 'isolation', 'state', 'pq', 'nsis')]
    [string]$Mutation = 'none'
)

$ErrorActionPreference = 'Stop'
$expectedBetaInstaller = 'b260cd76fa36142599458d38fd4c604494e1102861ebcda7963785bd3c26b0b1'
$expectedBetaZip = 'ad1c6d3b096f0bf824c02731558a8efb9fde69e26d7e7dd6b769b11f2df61de8'
$expectedOldInstaller = '26630ab4a8a2d9e8998d1592b609a90e89092a7e0403bb71589609c29ec30484'
$limitations = @(
    'The NSIS installer was not executed; its interactive UI, registry writes and Start-menu writes were not tested.',
    'The extracted uninstaller stub was inspected as a file but never executed.',
    'I2 simulates installer file replacement in a scratch directory; it does not use an existing installation.'
)
$script:checks = [System.Collections.ArrayList]::new()
$script:failed = $false
$script:rowData = [ordered]@{}
$script:started = (Get-Date).ToUniversalTime().ToString('o')

function Add-Check {
    param([string]$Name, [bool]$Ok, $Detail = $null)
    $item = [ordered]@{ name = $Name; ok = $Ok }
    if ($null -ne $Detail) { $item.detail = $Detail }
    [void]$script:checks.Add($item)
    if (-not $Ok) {
        $script:failed = $true
        throw "CHECK FAILED: $Name"
    }
}

function Get-Hash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Copy-VerifiedAsset {
    param([string]$Source, [string]$Expected, [string]$DestinationDirectory, [string]$Name)
    if (-not $Source) { throw "$Name is required for $Row" }
    $resolved = (Resolve-Path -LiteralPath $Source).Path
    Add-Check "$Name SHA-256 matches" ((Get-Hash $resolved) -eq $Expected) (Get-Hash $resolved)
    $destination = Join-Path $DestinationDirectory ([IO.Path]::GetFileName($resolved))
    Copy-Item -LiteralPath $resolved -Destination $destination
    Add-Check "$Name private copy retains SHA-256" ((Get-Hash $destination) -eq $Expected)
    return $destination
}

function Get-RelativeFiles([string]$Root) {
    $result = @{}
    foreach ($file in (Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName)) {
        $relative = [IO.Path]::GetRelativePath($Root, $file.FullName).Replace('\', '/')
        $result[$relative] = $file.FullName
    }
    return $result
}

function Get-InstallPayload([string]$Root, [bool]$IncludeUninstaller = $false) {
    $result = @{}
    foreach ($entry in (Get-RelativeFiles $Root).GetEnumerator()) {
        if ($entry.Key.StartsWith('$PLUGINSDIR/')) { continue }
        if (-not $IncludeUninstaller -and $entry.Key -eq 'uninstall.exe') { continue }
        $result[$entry.Key] = $entry.Value
    }
    return $result
}

function Expand-Installer([string]$Tool, [string]$Asset, [string]$Destination, [string]$Log) {
    if (Test-Path -LiteralPath $Destination) { throw "extraction destination is not fresh: $Destination" }
    [void](New-Item -ItemType Directory -Path $Destination)
    & $Tool x $Asset "-o$Destination" -y *> $Log
    Add-Check '7-Zip payload extraction exits zero' ($LASTEXITCODE -eq 0) $LASTEXITCODE
}

function Get-ZipInstallMap([string]$Root) {
    $package = Join-Path $Root 'scootercoin-0.21.0-beta1'
    Add-Check 'beta ZIP has its single expected package root' (Test-Path -LiteralPath $package -PathType Container)
    $result = @{}
    foreach ($entry in (Get-RelativeFiles $package).GetEnumerator()) {
        $relative = $entry.Key
        if ($relative.StartsWith('bin/')) {
            $name = [IO.Path]::GetFileName($relative)
            $relative = if ($name -eq 'scootercoin-qt.exe') { $name } else { "daemon/$name" }
        }
        $result[$relative] = $entry.Value
    }
    return $result
}

function Test-PayloadAgainstZip([string]$InstallRoot, [string]$ZipRoot) {
    $installer = Get-InstallPayload $InstallRoot
    $zip = Get-ZipInstallMap $ZipRoot
    $missing = @($zip.Keys | Where-Object { -not $installer.ContainsKey($_) } | Sort-Object)
    $extra = @($installer.Keys | Where-Object { -not $zip.ContainsKey($_) } | Sort-Object)
    Add-Check 'installer and ZIP contain the same 65 portable payload names' ($missing.Count -eq 0 -and $extra.Count -eq 0 -and $zip.Count -eq 65) @{ missing = $missing; extra = $extra; count = $zip.Count }
    $mismatched = [System.Collections.ArrayList]::new()
    foreach ($name in ($zip.Keys | Sort-Object)) {
        if ($installer.ContainsKey($name) -and (Get-Hash $installer[$name]) -ne (Get-Hash $zip[$name])) {
            [void]$mismatched.Add($name)
        }
    }
    Add-Check 'every portable installer payload file is byte-identical to the ZIP' ($mismatched.Count -eq 0) $mismatched
    $script:rowData.payload_files = $zip.Count
    $script:rowData.payload_names = @($zip.Keys | Sort-Object)
    $script:rowData.payload_mismatches = $mismatched
}

function Get-PeInfo([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64) { throw "truncated PE input: $Path" }
    $offset = [BitConverter]::ToInt32($bytes, 0x3c)
    if ($offset -lt 0 -or $offset + 24 -gt $bytes.Length) { throw "missing PE header: $Path" }
    if (-not ($bytes[$offset] -eq 0x50 -and $bytes[$offset + 1] -eq 0x45 -and $bytes[$offset + 2] -eq 0 -and $bytes[$offset + 3] -eq 0)) {
        throw "missing PE signature: $Path"
    }
    return [ordered]@{
        file = [IO.Path]::GetFileName($Path)
        sha256 = Get-Hash $Path
        machine = ('0x{0:x4}' -f [BitConverter]::ToUInt16($bytes, $offset + 4))
        large_address_aware = (([BitConverter]::ToUInt16($bytes, $offset + 22) -band 0x20) -ne 0)
    }
}

function Test-BetaPeFiles([string]$Root) {
    $paths = @(
        (Join-Path $Root 'scootercoin-qt.exe'),
        (Join-Path $Root 'daemon\scootercoind.exe'),
        (Join-Path $Root 'daemon\scootercoin-cli.exe'),
        (Join-Path $Root 'daemon\scootercoin-tx.exe'),
        (Join-Path $Root 'daemon\scootercoin-wallet.exe')
    )
    $records = [System.Collections.ArrayList]::new()
    foreach ($path in $paths) {
        $record = Get-PeInfo $path
        [void]$records.Add($record)
        Add-Check "$($record.file) is AMD64 and LARGE_ADDRESS_AWARE" ($record.machine -eq '0x8664' -and $record.large_address_aware) $record
    }
    $allFiles = Get-RelativeFiles $Root
    $nonPluginDlls = @($allFiles.Keys | Where-Object { $_.EndsWith('.dll') -and -not $_.StartsWith('$PLUGINSDIR/') })
    Add-Check 'portable install payload has no bundled runtime DLLs' ($nonPluginDlls.Count -eq 0) $nonPluginDlls
    Add-Check 'license and readme payload files are present' ((Test-Path -LiteralPath (Join-Path $Root 'COPYING.txt') -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $Root 'readme.txt') -PathType Leaf))
    Add-Check 'generated uninstaller stub is present but not executed' (Test-Path -LiteralPath (Join-Path $Root 'uninstall.exe') -PathType Leaf)
    $script:rowData.executables = $records
    $script:rowData.uninstaller = Get-PeInfo (Join-Path $Root 'uninstall.exe')
    $script:rowData.non_plugin_dlls = $nonPluginDlls
}

function Assert-NoDaemon {
    $process = @(Get-Process -Name 'scootercoind' -ErrorAction SilentlyContinue)
    if ($process.Count -ne 0) { throw 'a scootercoind process exists outside the completed synthetic row' }
}

function Write-NodeDriver([string]$Path) {
    $driver = @'
import argparse
import json
import os
import re
import subprocess
import sys
import traceback
from decimal import Decimal
from pathlib import Path

from beta_common import Checks, Node, RPCError, comparable_state, canonical, mine, sha256, stake_once, state
from beta_upgrade_test import old_stake_attempt


def load_snapshot(path):
    return json.loads(Path(path).read_text(), parse_float=Decimal)


def use_cli(node, cli):
    node.cli = Path(cli).resolve()
    if not node.cli.is_file():
        raise FileNotFoundError(node.cli)
    def cli_rpc(method, *params, quiet=False, wallet=None):
        command = [str(node.cli), f"-datadir={node.datadir}", "-regtest",
                   "-rpcconnect=127.0.0.1", f"-rpcport={node.rpc_port}",
                   "-rpcuser=poc", f"-rpcpassword={node.password}"]
        if wallet is not None:
            command.append(f"-rpcwallet={wallet}")
        command.append(method)
        command.extend(param if isinstance(param, str) else json.dumps(param, default=str) for param in params)
        creationflags = 0x08000000 if os.name == "nt" else 0
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=120, creationflags=creationflags)
        if result.returncode != 0:
            text = (result.stderr or result.stdout).strip()
            match = re.search(r"error code:\s*(-?\d+)\s*\nerror message:\s*\n?(.*)", text, re.S)
            error = {"code": int(match.group(1)), "message": match.group(2).strip()} if match else {
                "code": result.returncode, "message": text}
            raise RPCError(error)
        output = result.stdout.strip()
        if not output:
            return None
        try:
            return json.loads(output, parse_float=Decimal)
        except json.JSONDecodeError:
            return output
    node.rpc = cli_rpc


def pq_checks(node, checks, opened):
    balances = opened["balances"]
    checks.require("wallet remains explicitly PQ-disabled",
                   opened["wallet"].get("pq_enabled") is False and balances.get("pq_enabled") is False)
    checks.require("both PQ balance figures are zero and no PQ warning is folded in",
                   all(balances["pq_protected"][key] == 0 for key in ("trusted", "untrusted_pending", "immature")) and
                   all(balances["pq_unprotected"][key] == 0 for key in ("trusted", "untrusted_pending", "immature")) and
                   "pq_warning" not in balances, balances)
    checks.require("no PQ output appeared",
                   not any(out["scriptPubKey"].startswith("5120") for out in opened["listunspent"]))


def finish(root, checks, node, **extra):
    return checks.receipt(root, binary=node.daemon.name, binary_sha256=sha256(node.daemon),
                          cli=node.cli.name, cli_sha256=sha256(node.cli), **extra)["exit"]


def fresh(args):
    root = Path(args.workdir)
    checks = Checks("I1", "fresh-runtime")
    node = Node(args.daemon, root / "fresh-data", "installer-fresh", beta=True)
    use_cli(node, args.cli)
    staking = None
    try:
        node.start()
        checks.require("fresh-install runtime is the beta", "0.21.0(beta1)" in node.rpc("getnetworkinfo")["subversion"], node.identity())
        if args.mutation == "isolation":
            real_rpc = node.rpc
            def fake_peers(method, *params, **kwargs):
                if method == "getpeerinfo":
                    return [{"addr": "192.0.2.1:12345"}]
                return real_rpc(method, *params, **kwargs)
            node.rpc = fake_peers
        node.isolation(checks, "I1 start")
        checks.require("fresh synthetic wallet has no transaction history", node.rpc("getwalletinfo")["txcount"] == 0)
        pq_checks(node, checks, state(node))
        mining = node.rpc("getnewaddress", "synthetic-installer-mining", "legacy")
        mine(node, 105, mining)
        checks.require("fresh install mined synthetic coins", node.rpc("getblockcount") == 105)
        receive = node.rpc("getnewaddress", "synthetic-installer-receive", "legacy")
        sent = node.rpc("sendtoaddress", receive, 3)
        mine(node, 1, mining)
        checks.require("fresh install send/receive confirmed", node.rpc("gettransaction", sent)["confirmations"] == 1, sent)
        mine(node, 4, mining)
        staking = stake_once(node, checks)
        node.isolation(checks, "I1 end")
        pq_checks(node, checks, state(node))
    finally:
        if node.process is not None:
            checks.check("I1 daemon stopped over RPC and exited", node.stop() == 0)
    return finish(root, checks, node, send_txid=locals().get("sent"), staking=staking)


def old(args):
    root = Path(args.workdir)
    checks = Checks("I2", "old-runtime")
    node = Node(args.daemon, root / "S2", "installer-old")
    use_cli(node, args.cli)
    staking = None
    try:
        node.start()
        checks.require("installed-payload runtime is released 0.20.1", "0.20.1" in node.rpc("getnetworkinfo")["subversion"], node.identity())
        node.isolation(checks, "I2 old start")
        checks.require("old synthetic wallet is fresh", node.rpc("getwalletinfo")["txcount"] == 0)
        mining = node.rpc("getnewaddress", "synthetic-old-installer-mining", "legacy")
        mine(node, 105, mining)
        receive = node.rpc("getnewaddress", "synthetic-old-installer-receive", "legacy")
        sent = node.rpc("sendtoaddress", receive, 3)
        mine(node, 1, mining)
        checks.require("old install send/receive confirmed", node.rpc("gettransaction", sent)["confirmations"] == 1, sent)
        staking = old_stake_attempt(node, checks)
        (root / "old-staking.json").write_text(json.dumps(staking, indent=2, sort_keys=True, default=str) + "\n")
        (root / "old-state.json").write_text(json.dumps(state(node), indent=2, sort_keys=True, default=str) + "\n")
        node.isolation(checks, "I2 old end")
    finally:
        if node.process is not None:
            checks.check("I2 old daemon stopped over RPC and exited", node.stop() == 0)
    return finish(root, checks, node, send_txid=locals().get("sent"), staking=staking)


def upgrade(args):
    root = Path(args.workdir)
    checks = Checks("I2", "upgrade-runtime")
    node = Node(args.daemon, root / "S2", "installer-upgrade", beta=True)
    use_cli(node, args.cli)
    before = load_snapshot(root / "old-state.json")
    staking = None
    try:
        node.start()
        checks.require("upgraded runtime is the beta", "0.21.0(beta1)" in node.rpc("getnetworkinfo")["subversion"], node.identity())
        node.isolation(checks, "I2 beta start")
        opened = state(node)
        if args.mutation == "state":
            opened["listunspent"] = opened["listunspent"][1:]
            checks.check("MUTATION removed one opened UTXO before comparison", True)
        if args.mutation == "pq":
            opened["balances"]["pq_enabled"] = True
            checks.check("MUTATION changed the observed PQ-enabled flag", True)
        checks.require("upgrade keeps the exact old chain tip and height",
                       opened["height"] == before["height"] and opened["tip"] == before["tip"],
                       {"before_height": before["height"], "opened_height": opened["height"]})
        checks.require("all old balances, UTXOs and history survive in the same datadir",
                       canonical(comparable_state(opened, before)) == canonical(comparable_state(before)),
                       {"old_utxos": len(before["listunspent"]), "opened_utxos": len(opened["listunspent"])})
        pq_checks(node, checks, opened)
        mining = node.rpc("getnewaddress", "synthetic-upgraded-mining", "legacy")
        receive = node.rpc("getnewaddress", "synthetic-upgraded-receive", "legacy")
        sent = node.rpc("sendtoaddress", receive, 2)
        mine(node, 1, mining)
        checks.require("upgraded install send/receive confirmed", node.rpc("gettransaction", sent)["confirmations"] == 1, sent)
        height = node.rpc("getblockcount")
        if height < 110:
            mine(node, 110 - height, mining)
        checks.require("upgraded chain reached the regtest PoW cutoff", node.rpc("getblockcount") == 110)
        staking = stake_once(node, checks)
        node.isolation(checks, "I2 beta end")
        pq_checks(node, checks, state(node))
    finally:
        if node.process is not None:
            checks.check("I2 upgraded daemon stopped over RPC and exited", node.stop() == 0)
    return finish(root, checks, node, send_txid=locals().get("sent"), staking=staking)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("phase", choices=("fresh", "old", "upgrade"))
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--daemon", required=True)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--mutation", default="none")
    args = parser.parse_args()
    try:
        return {"fresh": fresh, "old": old, "upgrade": upgrade}[args.phase](args)
    except Exception:
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
'@
    [IO.File]::WriteAllText($Path, $driver, [Text.UTF8Encoding]::new($false))
}

function Invoke-NodePhase {
    param([string]$Phase, [string]$Daemon, [string]$Driver, [string]$Log)
    Assert-NoDaemon
    & $Python -B -u $Driver $Phase --workdir $Workdir --daemon $Daemon --cli (Join-Path (Split-Path -Parent $Daemon) 'scootercoin-cli.exe') --mutation $Mutation *> $Log
    $exit = $LASTEXITCODE
    $receiptPath = Join-Path $Workdir "$Row-$Phase-runtime.json"
    if (Test-Path -LiteralPath $receiptPath -PathType Leaf) {
        $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        foreach ($item in $receipt.checks) {
            [void]$script:checks.Add([ordered]@{ name = $item.name; ok = [bool]$item.ok; detail = $item.detail })
            if (-not $item.ok) { $script:failed = $true }
        }
        $script:rowData["${Phase}_runtime_receipt"] = $receipt
    }
    Add-Check "$Phase node harness exits zero" ($exit -eq 0) $exit
    Assert-NoDaemon
}

function Copy-Overlay([string]$OldRoot, [string]$BetaRoot) {
    $old = Get-InstallPayload $OldRoot $true
    $beta = Get-InstallPayload $BetaRoot $true
    $replaced = @($beta.Keys | Where-Object { $old.ContainsKey($_) } | Sort-Object)
    $added = @($beta.Keys | Where-Object { -not $old.ContainsKey($_) } | Sort-Object)
    $leftBehind = @($old.Keys | Where-Object { -not $beta.ContainsKey($_) } | Sort-Object)
    $leftHashes = @{}
    foreach ($name in $leftBehind) { $leftHashes[$name] = Get-Hash $old[$name] }
    foreach ($entry in $beta.GetEnumerator()) {
        $destination = Join-Path $OldRoot ($entry.Key.Replace('/', '\'))
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent)) { [void](New-Item -ItemType Directory -Path $parent -Force) }
        Copy-Item -LiteralPath $entry.Value -Destination $destination -Force
    }
    $badOverlay = @($beta.Keys | Where-Object { (Get-Hash (Join-Path $OldRoot ($_.Replace('/', '\')))) -ne (Get-Hash $beta[$_]) })
    Add-Check 'every beta file overlays its scratch install destination byte-for-byte' ($badOverlay.Count -eq 0) $badOverlay
    $changedLeftBehind = @($leftBehind | Where-Object { (Get-Hash (Join-Path $OldRoot ($_.Replace('/', '\')))) -ne $leftHashes[$_] })
    Add-Check 'files absent from the beta payload are left behind unchanged' ($changedLeftBehind.Count -eq 0) $changedLeftBehind
    $script:rowData.replaced = $replaced
    $script:rowData.added = $added
    $script:rowData.left_behind = $leftBehind
    $script:rowData.extraction_only_plugins_ignored = @((Get-RelativeFiles $OldRoot).Keys | Where-Object { $_.StartsWith('$PLUGINSDIR/') } | Sort-Object)
}

function Get-NsisIdentity([string]$Path) {
    $lines = [IO.File]::ReadAllLines($Path)
    $selected = @($lines | Where-Object {
        $_ -match '^\s*!define REGKEY ' -or
        $_ -match '^\s*InstallDir\s' -or
        $_ -match '^\s*InstallDirRegKey\s' -or
        $_ -match '^\s*WriteUninstaller\s' -or
        $_ -match '^\s*WriteRegStr HKCU "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall' -or
        $_ -match '^\s*WriteRegStr HKCR '
    } | ForEach-Object { $_.Trim() })
    $dataReferences = @($lines | Where-Object { $_ -match '\$APPDATA|APPDATA|wallet\.dat|wallets|\.scootercoin' })
    return [ordered]@{ identity_lines = $selected; data_directory_references = $dataReferences }
}

function Test-Nsis {
    foreach ($name in @('OldNsisTemplate', 'BetaNsisTemplate', 'BetaGeneratedNsis')) {
        if (-not (Get-Variable -Name $name).Value) { throw "$name is required for I3" }
    }
    $betaPath = (Resolve-Path -LiteralPath $BetaNsisTemplate).Path
    if ($Mutation -eq 'nsis') {
        $originalBetaText = [IO.File]::ReadAllText($betaPath)
        $betaPath = Join-Path $Workdir 'mutated-beta-setup.nsi.in'
        $mutated = $originalBetaText.Replace('InstallDir $PROGRAMFILES64\Scootercoin', 'InstallDir $PROGRAMFILES64\ScootercoinMutation')
        [IO.File]::WriteAllText($betaPath, $mutated, [Text.UTF8Encoding]::new($false))
    }
    $oldIdentity = Get-NsisIdentity (Resolve-Path -LiteralPath $OldNsisTemplate).Path
    $betaIdentity = Get-NsisIdentity $betaPath
    $generatedIdentity = Get-NsisIdentity (Resolve-Path -LiteralPath $BetaGeneratedNsis).Path
    $betaResolvedLines = @($betaIdentity.identity_lines | ForEach-Object {
        $_.Replace('@PACKAGE_TARNAME@', 'scootercoin').Replace('@PACKAGE_NAME@', 'Scootercoin Core').Replace('@PACKAGE_VERSION@', '0.21.0').Replace('@BITCOIN_GUI_NAME@@EXEEXT@', 'scootercoin-qt.exe')
    })
    Add-Check 'beta and 0.20.1 use identical install-directory and registry/uninstall identities' ((ConvertTo-Json $oldIdentity.identity_lines -Depth 4 -Compress) -eq (ConvertTo-Json $betaIdentity.identity_lines -Depth 4 -Compress)) @{ old = $oldIdentity.identity_lines; beta = $betaIdentity.identity_lines }
    Add-Check 'generated beta NSIS preserves the source-template identities' ((ConvertTo-Json $betaResolvedLines -Depth 4 -Compress) -eq (ConvertTo-Json $generatedIdentity.identity_lines -Depth 4 -Compress)) $generatedIdentity.identity_lines
    Add-Check 'neither NSIS template references the wallet data directory' ($oldIdentity.data_directory_references.Count -eq 0 -and $betaIdentity.data_directory_references.Count -eq 0 -and $generatedIdentity.data_directory_references.Count -eq 0) @{ old = $oldIdentity.data_directory_references; beta = $betaIdentity.data_directory_references; generated = $generatedIdentity.data_directory_references }
    Add-Check '0.20.1 and RC source NSIS templates are byte-identical' ((Get-Hash (Resolve-Path -LiteralPath $OldNsisTemplate).Path) -eq (Get-Hash (Resolve-Path -LiteralPath $BetaNsisTemplate).Path))
    $generatedText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $BetaGeneratedNsis).Path)
    $version = [regex]::Match($generatedText, 'VIAddVersionKey ProductVersion "([^"]+)"').Groups[1].Value
    Add-Check 'generated beta NSIS numeric package version is recorded' ($version -eq '0.21.0') $version
    $script:rowData.old = $oldIdentity
    $script:rowData.beta = $betaIdentity
    $script:rowData.generated = $generatedIdentity
    $script:rowData.generated_product_version = $version
    $script:rowData.template_sha256 = Get-Hash (Resolve-Path -LiteralPath $OldNsisTemplate).Path
}

function Write-FinalReceipt {
    $passed = @($script:checks | Where-Object { $_.ok }).Count
    $total = $script:checks.Count
    $exit = if ($script:failed -or $passed -ne $total) { 1 } else { 0 }
    $result = [ordered]@{
        schema = 1
        row = $Row
        mutation = $Mutation
        started_utc = $script:started
        ended_utc = (Get-Date).ToUniversalTime().ToString('o')
        passed = $passed
        total = $total
        exit = $exit
        checks = $script:checks
        data = $script:rowData
        installer_executed = $false
        gui_executed = $false
        uninstaller_executed = $false
        registry_or_start_menu_written = $false
        limitations = $limitations
        synthetic_regtest_only = $true
        scratch_layout = if ($Row -eq 'I1') { 'D1=extracted beta install directory; fresh-data=explicit synthetic datadir' } elseif ($Row -eq 'I2') { 'D2=extracted 0.20.1 directory overlaid by beta; S2=the same synthetic datadir for both versions' } else { 'static NSIS source/generated-script inspection only' }
    }
    $jsonPath = Join-Path $Workdir "$Row-receipt.json"
    $mdPath = Join-Path $Workdir "$Row-receipt.md"
    [IO.File]::WriteAllText($jsonPath, (ConvertTo-Json $result -Depth 8) + "`n", [Text.UTF8Encoding]::new($false))
    $lines = @("# $Row installer receipt", "", "Result: **$(if ($exit -eq 0) { 'PASS' } else { 'FAIL' }) — $passed/$total checks**.", "", "Mutation: ``$Mutation``. Installer executed: **no**. GUI executed: **no**.", "")
    if ($Row -eq 'I1') {
        $lines += "Portable payload files compared byte-for-byte with the ZIP: **$($script:rowData.payload_files)**."
    } elseif ($Row -eq 'I2') {
        $lines += "Overlay files: **$($script:rowData.replaced.Count) replaced, $($script:rowData.added.Count) added, $($script:rowData.left_behind.Count) left behind**."
        $lines += 'Both versions used the same explicit synthetic `S2` data directory.'
    } else {
        $lines += 'The install directory, registry identities and uninstall key are unchanged; no data-directory reference was found.'
    }
    $lines += ''
    $lines += $limitations | ForEach-Object { "- $_" }
    [IO.File]::WriteAllLines($mdPath, $lines, [Text.UTF8Encoding]::new($false))
    Write-Host "$Row $Mutation exit=$exit checks=$passed/$total receipt=$jsonPath"
    return $exit
}

if (Test-Path -LiteralPath $Workdir) { throw "workdir must be fresh: $Workdir" }
[void](New-Item -ItemType Directory -Path $Workdir -Force)
$assets = Join-Path $Workdir 'assets'
[void](New-Item -ItemType Directory -Path $assets)
$exit = 1
try {
    if ($Row -in @('I1', 'I2')) {
        $tool = (Resolve-Path -LiteralPath $SevenZip).Path
        $toolInfo = & $tool i 2>&1
        $toolExit = $LASTEXITCODE
        $toolVersion = @($toolInfo | Select-Object -First 3)
        Add-Check '7-Zip extractor is available without executing either installer' ($toolExit -eq 0 -and @($toolVersion | Where-Object { $_ -match '7-Zip' }).Count -gt 0) $toolVersion
        $script:rowData.extractor = @{ sha256 = Get-Hash $tool; version = ($toolVersion -join "`n"); authenticode = [string](Get-AuthenticodeSignature -LiteralPath $tool).Status }
        $betaInstallerCopy = Copy-VerifiedAsset $BetaInstaller $expectedBetaInstaller $assets 'beta installer'
        $betaZipCopy = Copy-VerifiedAsset $BetaZip $expectedBetaZip $assets 'beta ZIP'
    }
    switch ($Row) {
        'I1' {
            $d1 = Join-Path $Workdir 'D1'
            $zipRoot = Join-Path $Workdir 'zip'
            Expand-Installer $tool $betaInstallerCopy $d1 (Join-Path $Workdir 'extract-beta.log')
            Expand-Archive -LiteralPath $betaZipCopy -DestinationPath $zipRoot
            if ($Mutation -eq 'payload') { Add-Content -LiteralPath (Join-Path $d1 'readme.txt') -Value 'payload mutation' }
            if ($Mutation -eq 'pe') {
                $pePath = Join-Path $d1 'daemon\scootercoin-tx.exe'
                $bytes = [IO.File]::ReadAllBytes($pePath)
                $offset = [BitConverter]::ToInt32($bytes, 0x3c)
                $bytes[$offset + 4] = 0x4c
                $bytes[$offset + 5] = 0x01
                [IO.File]::WriteAllBytes($pePath, $bytes)
            }
            Test-BetaPeFiles $d1
            Test-PayloadAgainstZip $d1 $zipRoot
            $driver = Join-Path $Workdir 'installer_node_driver.py'
            Write-NodeDriver $driver
            $commonPath = (Resolve-Path -LiteralPath (Join-Path $Repository 'test\pq\beta_common.py')).Path
            $env:PYTHONPATH = Split-Path -Parent $commonPath
            Invoke-NodePhase 'fresh' (Join-Path $d1 'daemon\scootercoind.exe') $driver (Join-Path $Workdir 'fresh-node.log')
            $script:rowData.daemon_sha256 = Get-Hash (Join-Path $d1 'daemon\scootercoind.exe')
            $script:rowData.cli_sha256 = Get-Hash (Join-Path $d1 'daemon\scootercoin-cli.exe')
        }
        'I2' {
            $oldInstallerCopy = Copy-VerifiedAsset $OldInstaller $expectedOldInstaller $assets '0.20.1 installer'
            $d2 = Join-Path $Workdir 'D2'
            $betaOverlay = Join-Path $Workdir 'beta-overlay'
            Expand-Installer $tool $oldInstallerCopy $d2 (Join-Path $Workdir 'extract-old.log')
            Expand-Installer $tool $betaInstallerCopy $betaOverlay (Join-Path $Workdir 'extract-beta.log')
            $driver = Join-Path $Workdir 'installer_node_driver.py'
            Write-NodeDriver $driver
            $commonPath = (Resolve-Path -LiteralPath (Join-Path $Repository 'test\pq\beta_common.py')).Path
            $env:PYTHONPATH = Split-Path -Parent $commonPath
            Invoke-NodePhase 'old' (Join-Path $d2 'daemon\scootercoind.exe') $driver (Join-Path $Workdir 'old-node.log')
            Copy-Overlay $d2 $betaOverlay
            Invoke-NodePhase 'upgrade' (Join-Path $d2 'daemon\scootercoind.exe') $driver (Join-Path $Workdir 'upgrade-node.log')
        }
        'I3' {
            Test-Nsis
        }
    }
} catch {
    if (-not $script:failed) {
        [void]$script:checks.Add([ordered]@{ name = 'unexpected test error'; ok = $false; detail = $_.Exception.Message })
        $script:failed = $true
    }
} finally {
    $remaining = @(Get-Process -Name 'scootercoind' -ErrorAction SilentlyContinue)
    if ($remaining.Count -ne 0) {
        [void]$script:checks.Add([ordered]@{ name = 'no scootercoind process remains'; ok = $false; detail = $remaining.Count })
        $script:failed = $true
    }
    $exit = Write-FinalReceipt
}
exit $exit

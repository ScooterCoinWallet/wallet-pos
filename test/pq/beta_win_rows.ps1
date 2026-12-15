#Requires -Version 7
<##
Run one released-0.20.1 Windows phase for the synthetic beta data rows.
No GUI is started. Every Python phase requires an explicit synthetic workdir.
##>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('create-old', 'downgrade-old', 'pq-downgrade')]
    [string]$Row,

    [Parameter(Mandatory = $true)]
    [string]$Repository,

    [Parameter(Mandatory = $true)]
    [string]$OldDaemon,

    [Parameter(Mandatory = $true)]
    [string]$Workdir,

    [string]$VerifiedAsset,
    [string]$Python = 'python',
    [string]$MutationSource
)

$ErrorActionPreference = 'Stop'
$testRoot = Join-Path $Repository 'test\pq'
$common = @('--workdir', $Workdir, '--old-daemon', $OldDaemon)

switch ($Row) {
    'create-old' {
        $script = Join-Path $testRoot 'beta_upgrade_test.py'
        $arguments = @('create-old') + $common
        if ($VerifiedAsset) {
            $arguments += @('--asset', $VerifiedAsset)
        }
    }
    'downgrade-old' {
        $script = Join-Path $testRoot 'beta_upgrade_test.py'
        $arguments = @('downgrade-old') + $common
    }
    'pq-downgrade' {
        $script = Join-Path $testRoot 'beta_downgrade_test.py'
        $arguments = @('old-attempt') + $common
        if ($MutationSource) {
            $arguments += @('--source-datadir', $MutationSource)
        }
    }
}

& $Python $script @arguments
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$process = Get-Process -Name 'scootercoind' -ErrorAction SilentlyContinue
if ($null -ne $process) {
    Write-Error 'A scootercoind process remains after the released-node phase.'
    exit 1
}
exit 0

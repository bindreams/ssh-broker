# Run a release exe as a user does: `install`, which must say it installed `Version` and leave this exe as sshd's
# `DefaultShell`, then `ssh <account>@localhost <command>`, which sshd runs through that shell. The account is a new
# administrator with no session on the runner, so the shim runs the command itself and says why on stderr.
# Needs an elevated shell and setup-sshd.ps1 run before (`SSHD_DIR`). CI only.
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$work = Join-Path $env:RUNNER_TEMP 'run-asset'
New-Item -ItemType Directory -Force $work | Out-Null

# install -----

$out, $err = (Join-Path $work 'install.out'), (Join-Path $work 'install.err')
& $Exe install > $out 2> $err
$code = $LASTEXITCODE
Get-Content -LiteralPath $out
Get-Content -LiteralPath $err
if ($code -ne 0) { throw "install exited with $code" }
$printed = @(Get-Content -LiteralPath $out | Where-Object { $_ })
if ($printed.Count -eq 0) { throw 'install printed nothing on standard output' }
$last = $printed[-1]
if ($last -ne "ssh-broker v$Version has been installed!") { throw "install's last line is '$last', not the installed line of v$Version" }

$installed = 'C:\ProgramData\ssh-broker\ssh-broker.exe'
if ((Get-FileHash -LiteralPath $installed).Hash -ne (Get-FileHash -LiteralPath $Exe).Hash) {
    throw "$installed is not a copy of $Exe"
}
$shell = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\OpenSSH').DefaultShell
if ($shell -ne $installed) { throw "sshd's DefaultShell is '$shell', not $installed" }

# a login -----

$account = 'sbrunasset'
# 14 characters: `net user` asks before it takes a longer one.
$password = 'Aa1!{0}' -f [guid]::NewGuid().ToString('N').Substring(0, 10)
net user $account $password /add
if ($LASTEXITCODE -ne 0) { throw "net user $account /add exited with $LASTEXITCODE" }
net localgroup Administrators $account /add
if ($LASTEXITCODE -ne 0) { throw "net localgroup Administrators $account /add exited with $LASTEXITCODE" }

# An administrator's keys are in the administrators' file, which only SYSTEM and Administrators may hold.
$key = Join-Path $work 'id'
& (Join-Path $env:SSHD_DIR 'ssh-keygen.exe') -q -t ed25519 -N '' -f $key
if ($LASTEXITCODE -ne 0) { throw "ssh-keygen exited with $LASTEXITCODE" }
icacls $work /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls $work exited with $LASTEXITCODE" }
$keys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
Get-Content -LiteralPath "$key.pub" | Add-Content -LiteralPath $keys
icacls $keys /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls $keys exited with $LASTEXITCODE" }

$marker = 'run-asset-login'
$out, $err = (Join-Path $work 'ssh.out'), (Join-Path $work 'ssh.err')
& (Join-Path $env:SSHD_DIR 'ssh.exe') -n -i $key -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no `
    -o UserKnownHostsFile=NUL "$account@localhost" "echo $marker" > $out 2> $err
$code = $LASTEXITCODE
$shown, $said = (Get-Content -Raw -LiteralPath $out), (Get-Content -Raw -LiteralPath $err)
"ssh exited with $code; stdout:"
$shown
'stderr:'
$said
if ($code -ne 0) { throw "ssh exited with $code" }
if ("$shown" -notmatch $marker) { throw "the login did not run its command" }
if ("$said" -notmatch 'ssh-broker: ') { throw "the login did not run through ssh-broker" }

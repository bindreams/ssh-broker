# Set up the runner's sshd for the tests and the release check: one edit of `sshd_config`, checked by the sshd the
# service runs, and the restart that reads it. sshd then logs every detail to `%ProgramData%\ssh\logs\sshd.log`, which
# a test that fails through sshd reads and a failed job uploads; what it logs before reading its config, such as a
# fatal error in it, goes to the OpenSSH event channels. `SSHD_DIR`, for the job's later steps, is the
# directory of that sshd and its clients. CI only.
#
# The x64 image's sshd is the one in the box of Windows Server 2025 (OpenSSH 9.5). The arm64 image, Windows 11, has
# none, and its capability cannot be added: the image turns Windows Update off. Microsoft's release of the same
# version is installed instead. The MSI installs the service `sshd` and starts it, and sshd writes
# `%ProgramData%\ssh\sshd_config` and the host keys before it reports running; `Start-Service` waits for that, here and
# for the x64 image's sshd, which writes its config on its first start.
#
# As on x64, one directory holds the clients and the server and is on the system PATH: a session finds `scp.exe` and
# `sftp-server.exe` through the registry's PATH, not sshd's, and `scp` starts the `ssh.exe` beside it. The Client
# feature is what puts the directory on the PATH, ahead of the image's own clients. `AllowGroups` is the x64 image's
# line.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

[string[]]$lines = 'LogLevel DEBUG3', 'SyslogFacility LOCAL0'

# What could start sshd besides the tests: its start type, its recovery actions, its triggers.
function Show-SshdService {
    foreach ($query in 'qc', 'qfailure', 'qfailureflag', 'qtriggerinfo') {
        & sc.exe $query sshd
        if ($LASTEXITCODE -ne 0) { throw "sc.exe $query sshd exited with $LASTEXITCODE" }
    }
}

if ($env:RUNNER_ARCH -eq 'ARM64') {
    $msi = Join-Path $env:RUNNER_TEMP 'OpenSSH-ARM64-v9.5.0.0.msi'
    Invoke-WebRequest -Uri 'https://github.com/PowerShell/Win32-OpenSSH/releases/download/v9.5.0.0p1-Beta/OpenSSH-ARM64-v9.5.0.0.msi' -OutFile $msi
    $expected = '20c1ddaa6ba0bf0cb01997d6628cadd98efef8e5ef2431f9f03abe5fe885f281'
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $msi).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "$msi has SHA-256 $actual, expected $expected" }
    $install = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", 'ADDLOCAL=Client,Server', '/qn', '/norestart' -Wait -PassThru
    if ($install.ExitCode -ne 0) { throw "msiexec exited with $($install.ExitCode)" }
    'The sshd service as the MSI installed it:'
    Show-SshdService
    # The MSI restarts sshd at once whenever it exits on its own. The in-box service and the zip's install-sshd.ps1
    # set no recovery actions, so the tests run against that configuration.
    & sc.exe failure sshd reset= 0 actions= ''
    if ($LASTEXITCODE -ne 0) { throw "sc.exe failure sshd exited with $LASTEXITCODE" }
    $lines = @('AllowGroups administrators "openssh users"') + $lines
}

Start-Service sshd

# The service's own program: the job's PATH may find another sshd.
$image = [Environment]::ExpandEnvironmentVariables(
    (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\sshd').ImagePath)
$sshd = if ($image -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($image -match '^\s*(.+?\.exe)(\s|$)') { $Matches[1] } else {
    throw "the sshd service's ImagePath '$image' names no program"
}
$dir = Split-Path -Parent $sshd

if ($env:RUNNER_ARCH -eq 'ARM64') {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' |
        ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') }
    foreach ($tool in 'scp.exe', 'sftp-server.exe') {
        $found = $machine | Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ $tool)) } | Select-Object -First 1
        if ($found -ne $dir) { throw "a session finds $tool in '$found', not in $dir" }
    }
}

# Ahead of the first `Match` block, where a line applies to every connection.
$config = Join-Path $env:ProgramData 'ssh\sshd_config'
$text = [System.Collections.Generic.List[string]](Get-Content -LiteralPath $config)
$at = $text.FindIndex([Predicate[string]]{ param($line) $line -match '^\s*Match\s' })
if ($at -lt 0) { $at = $text.Count }
$text.InsertRange($at, $lines)
Set-Content -LiteralPath $config -Value $text
& $sshd -t
if ($LASTEXITCODE -ne 0) { throw "$sshd -t refused $config" }
# The state and the controls sshd accepts (STOPPABLE), which the restart's STOP needs.
'The sshd service before the restart:'
& sc.exe queryex sshd
# sshd refused the STOP once in about 60 x64 jobs, 2.5 min after boot (run 48701884802); the cause is not pinned, and
# ssh-broker#142 asks whether the product is affected. A refused STOP ends the service's process instead, which the
# service manager then marks Stopped: sshd has no recovery actions to start it again (the arm64 branch above removes
# the MSI's). The process is held from before the STOP, so ending it cannot hit a reused id.
$serviceId = { (Get-CimInstance Win32_Service -Filter "Name = 'sshd'").ProcessId }
$held = [Diagnostics.Process]::GetProcessById((& $serviceId))
# Opens the handle, which reserves the id: if the service still reports it, the held process is the service's.
$null = $held.SafeHandle
if ($held.Id -ne (& $serviceId)) { throw "sshd's service process changed from $($held.Id) while it was being opened" }
try {
    throw 'forced refusal (throwaway branch)'
    Stop-Service sshd
} catch {
    for ($e = $_.Exception; $e; $e = $e.InnerException) {
        $code = if ($e -is [ComponentModel.Win32Exception]) { " (Win32 error $($e.NativeErrorCode))" } else { '' }
        "$($e.GetType().FullName): $($e.Message)$code"
    }
    & sc.exe queryex sshd
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    "Booted $($boot.ToUniversalTime().ToString('o')); the service manager's events for sshd since:"
    Get-WinEvent -ErrorAction Continue -FilterHashtable @{
        LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = $boot
    } | Where-Object Message -match 'OpenSSH SSH Server|\bsshd\b' |
        Format-Table -AutoSize -Wrap @{ n = 'Time'; e = { $_.TimeCreated.ToUniversalTime().ToString('o') } }, Id, Message
    Get-CimInstance Win32_Process -Filter "Name = 'sshd.exe'" |
        Format-Table -AutoSize -Wrap ProcessId, ParentProcessId, @{ n = 'Created'; e = { $_.CreationDate.ToUniversalTime().ToString('o') } }, CommandLine
    $held.Kill()
    $held.WaitForExit()
    "Ended sshd's process $($held.Id)."
    # The service manager marks the service Stopped only after it sees the process exit.
    (Get-Service sshd).WaitForStatus('Stopped')
    'The sshd service stopped.'
}
Start-Service sshd
'Forced branch, after Start-Service:'
& sc.exe queryex sshd
'The sshd service the tests run:'
Show-SshdService

"SSHD_DIR=$dir" >> $env:GITHUB_ENV

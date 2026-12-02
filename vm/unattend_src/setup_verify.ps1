# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi

$ErrorActionPreference = 'Continue'

# 1. Enable Remote Desktop and firewall rule
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue

# 2. Disable sleep/hibernation/Fast Startup so ACPI shutdown/boot always does a full cold kernel boot
powercfg /h off
powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 0

# 3. Provision WinRM (Basic auth + HTTP over localhost-forwarded port 5985) with immediate start
Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $true
New-NetFirewallRule -Name "WinRM-HTTP-5985" -DisplayName "WinRM HTTP 5985" -Protocol TCP -LocalPort 5985 -Action Allow -ErrorAction SilentlyContinue
sc.exe config WinRM start= auto | Out-Null
Restart-Service WinRM

# 4. Collect system verification facts
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$tpm = Get-Tpm
$sb = $false
try { $sb = Confirm-SecureBootUEFI } catch {}
$ips = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -ExpandProperty IPAddress) -join ','

$report = @(
    "Timestamp=$(Get-Date -Format o)"
    "ComputerName=$env:COMPUTERNAME"
    "UserName=$env:USERNAME"
    "OSCaption=$($os.Caption)"
    "OSVersion=$($os.Version)"
    "OSBuild=$($os.BuildNumber)"
    "Architecture=$($os.OSArchitecture)"
    "CPU=$($cpu.Name)"
    "LogicalProcessors=$($cs.NumberOfLogicalProcessors)"
    "TotalMemoryGB=$([math]::Round($cs.TotalPhysicalMemory / 1GB, 2))"
    "HypervisorPresent=$($cs.HypervisorPresent)"
    "SecureBootUEFI=$sb"
    "TpmPresent=$($tpm.TpmPresent)"
    "TpmReady=$($tpm.TpmReady)"
    "IPv4=$ips"
    "WinRM=Enabled"
) -join "`r`n"

$report | Out-File -FilePath C:\kvm_setup_verified.txt -Encoding utf8

# 5. Write verification marker to COM1 so host setup script detects completion
try {
    $port = New-Object System.IO.Ports.SerialPort COM1,115200,None,8,one
    $port.Open()
    $port.WriteLine("---WIN11_KVM_READY_BEGIN---")
    $port.WriteLine($report)
    $port.WriteLine("---WIN11_KVM_READY_END---")
    $port.Close()
} catch {
    $_ | Out-File -FilePath C:\kvm_serial_err.txt -Encoding utf8
}

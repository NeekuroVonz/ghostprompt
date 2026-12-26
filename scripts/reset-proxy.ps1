<#
.SYNOPSIS
  Emergency reset: puts Windows back the way it was before GhostPrompt.
.DESCRIPTION
  Works without the app. Restores the PAC address, the CLI certificate variables and, with
  -RemoveCA, removes the "GhostPrompt Local CA" from the user's trusted roots.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\reset-proxy.ps1 -RemoveCA
#>
param([switch]$RemoveCA)

$ErrorActionPreference = 'Stop'
$internet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$environment = 'HKCU:\Environment'
$backup = 'HKCU:\Software\GhostPrompt'

function Restore-Value([string]$Path, [string]$Name, [string]$OursPattern) {
    $current = (Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue).$Name
    if ($current -notlike $OursPattern) {
        Write-Host "$Name is not set by GhostPrompt. Left unchanged."
        return
    }
    $previous = (Get-ItemProperty -Path $backup -ErrorAction SilentlyContinue)."Prev$Name"
    if ($previous) {
        Set-ItemProperty -Path $Path -Name $Name -Value $previous
        Write-Host "$Name restored to $previous"
    } else {
        Remove-ItemProperty -Path $Path -Name $Name
        Write-Host "$Name removed."
    }
    Remove-ItemProperty -Path $backup -Name "Prev$Name" -ErrorAction SilentlyContinue
}

Restore-Value $internet 'AutoConfigURL' 'http://127.0.0.1:87[89]?/proxy.pac*'

if ($RemoveCA) {
    Restore-Value $environment 'NODE_EXTRA_CA_CERTS' '*\GhostPrompt\certs\*'
    Restore-Value $environment 'REQUESTS_CA_BUNDLE' '*\GhostPrompt\certs\*'
    Write-Host 'Windows may ask you to confirm removing the certificate. Choose Yes.'
    & "$env:SystemRoot\System32\certutil.exe" -user -delstore Root 'GhostPrompt Local CA'
    if ($LASTEXITCODE -ne 0) { Write-Warning 'The CA was not removed (it may not be installed).' }
}

# Tell running programs to reload the proxy settings and the environment.
Add-Type -Namespace GhostPrompt -Name Native -MemberDefinition @'
[DllImport("wininet.dll", SetLastError = true)]
public static extern bool InternetSetOption(IntPtr handle, int option, IntPtr buffer, int length);
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr w, string l, uint flags, uint timeout, out UIntPtr result);
'@
[void][GhostPrompt.Native]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
[void][GhostPrompt.Native]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
$result = [UIntPtr]::Zero
[void][GhostPrompt.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 2000, [ref]$result)

Write-Host 'Done. Restart open browsers and terminals.'

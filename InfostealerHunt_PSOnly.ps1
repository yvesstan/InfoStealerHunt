<#
.SYNOPSIS
  Infostealer hunting (PowerShell-only) + automatic evidence collection + IOC highlighting + HTML/JSON report.

.NOTES
  - Run as Administrator.
  - PowerShell-only (no external tools).
  - Save as: C:\InfostealerHunt_PSOnly.ps1
#>

param(
  [string]$OutputHtmlPath = "",
  [string]$EvidenceRoot = "",
  [switch]$ComputeHashes = $true,
  [string]$KnownBadHashesFile = "",
  [switch]$ZipEvidence = $true
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Timestamp + hostname (avoid $Host)
$ts = (Get-Date).ToString("yyyyMMdd_HHmmss")
$Hostname = $env:COMPUTERNAME

if (-not $OutputHtmlPath) { $OutputHtmlPath = Join-Path $PWD "InfostealerReport_${Hostname}_${ts}.html" }
if (-not $EvidenceRoot)   { $EvidenceRoot   = "C:\InfostealerEvidence_${Hostname}_${ts}" }

# Evidence dirs
New-Item -Path $EvidenceRoot -ItemType Directory -Force | Out-Null
$filesDir = Join-Path $EvidenceRoot "files"
New-Item -Path $filesDir -ItemType Directory -Force | Out-Null

function Save-Text([string]$path, [string]$content) {
  $dir = Split-Path $path -Parent
  if (!(Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
  $content | Out-File -FilePath $path -Encoding UTF8 -Force
}
function Is-PrivateIP([string]$ip) {
  if ([string]::IsNullOrWhiteSpace($ip)) { return $true }
  return ($ip -match '^(10\.)' -or $ip -match '^(192\.168\.)' -or $ip -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.')
}
function File-SafeCopy([string]$src, [string]$dstRoot) {
  try {
    if (-not (Test-Path $src)) { return $null }
    $rel = $src -replace '^[A-Za-z]:\\', '' -replace '[\\/:*?"<>|]', '_'
    $dst = Join-Path $dstRoot $rel
    $parent = Split-Path $dst -Parent
    if (!(Test-Path $parent)) { New-Item -Path $parent -ItemType Directory -Force | Out-Null }
    Copy-Item -Path $src -Destination $dst -Force -ErrorAction Stop
    return $dst
  } catch {
    try {
      $robocopy = (Get-Command robocopy -ErrorAction SilentlyContinue)
      if ($robocopy) {
        $targetDir = Split-Path (Join-Path $dstRoot $rel) -Parent
        if (!(Test-Path $targetDir)) { New-Item -Path $targetDir -ItemType Directory -Force | Out-Null }
        cmd.exe /c "robocopy `"$([io.path]::GetDirectoryName($src))`" `"$targetDir`" `"$([io.path]::GetFileName($src))`" /NFL /NDL /NJH /NJS /nc /ns" | Out-Null
        $possible = Join-Path $targetDir ([io.path]::GetFileName($src))
        if (Test-Path $possible) { return $possible }
      }
    } catch {}
    return $null
  }
}

# Known-bad hashes (optional)
$knownBad = @{}
if ($KnownBadHashesFile -and (Test-Path $KnownBadHashesFile)) {
  Get-Content $KnownBadHashesFile | ForEach-Object {
    $h = $_.Trim()
    if ($h -match '^[0-9a-fA-F]{64}$') { $knownBad[$h.ToLower()] = $true }
  }
}

# Metadata
$meta = [ordered]@{
  Hostname    = $Hostname
  CollectedAt = (Get-Date).ToString("u")
  User        = (whoami) -join ""
  OS          = (Get-CimInstance Win32_OperatingSystem | Select-Object -ExpandProperty Caption) + " " +
                (Get-CimInstance Win32_OperatingSystem | Select-Object -ExpandProperty Version)
  LastBoot    = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
  IPv4        = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress) -join ", "
}
Save-Text (Join-Path $EvidenceRoot "metadata.json") (ConvertTo-Json $meta -Depth 4)

# 1) Processes + heuristics
$procList = Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine,CreationDate,ParentProcessId
$procList | Export-Csv -Path (Join-Path $EvidenceRoot "processes.csv") -NoTypeInformation -Encoding UTF8

$suspiciousProcs = @()
foreach ($p in $procList) {
  $reason = $null
  if (-not $p.ExecutablePath) {
    $reason = "Missing ExecutablePath (could be injected or system process)."
  } else {
    $lp = $p.ExecutablePath.ToLower()
    if ($lp -match '\\appdata\\' -or $lp -match '\\temp\\' -or ($lp -match '\\users\\' -and $lp -match '\\appdata\\')) {
      $reason = "Executable in user-writable path (AppData/Temp)."
    } elseif ($lp -match '\.tmp$') {
      $reason = "Temporary file name pattern."
    }
  }
  if ($reason) {
    $obj = [pscustomobject]@{
      ProcessId      = $p.ProcessId
      Name           = $p.Name
      ExecutablePath = $p.ExecutablePath
      CommandLine    = $p.CommandLine
      ParentPID      = $p.ParentProcessId
      Reason         = $reason
      EvidencePath   = $null
    }
    if ($p.ExecutablePath) {
      $copied = File-SafeCopy -src $p.ExecutablePath -dstRoot $filesDir
      if ($copied) { $obj.EvidencePath = $copied }
    }
    $suspiciousProcs += $obj
  }
}

# 2) Network connections
$netRows = @()
$netCsvPath = Join-Path $EvidenceRoot "network_connections.csv"
try {
  $conns = Get-NetTCPConnection -ErrorAction Stop
  foreach ($c in $conns) {
    $remoteIP = $c.RemoteAddress
    $netRows += [pscustomobject]@{
      Local           = "$($c.LocalAddress):$($c.LocalPort)"
      Remote          = "$($c.RemoteAddress):$($c.RemotePort)"
      State           = $c.State
      OwningProcess   = $c.OwningProcess
      RemoteIsPrivate = Is-PrivateIP $remoteIP
    }
  }
} catch {
  (netstat -ano | Select-String "TCP") | ForEach-Object {
    $parts = ($_ -split '\s+') | Where-Object { $_ -ne "" }
    if ($parts.Count -ge 5) {
      $local = $parts[1]; $remote = $parts[2]; $state = $parts[3]; $nsPid = $parts[4]
      $remoteIP = ($remote -split ':')[0]
      $netRows += [pscustomobject]@{
        Local           = $local
        Remote          = $remote
        State           = $state
        OwningProcess   = [int]$nsPid
        RemoteIsPrivate = Is-PrivateIP $remoteIP
      }
    }
  }
}
$netRows | Export-Csv -Path $netCsvPath -NoTypeInformation -Encoding UTF8
$externalEstablished = $netRows | Where-Object { $_.State -eq "Established" -and $_.RemoteIsPrivate -eq $false }

# 3) Autoruns (Run keys)
$runKeys = @(
  "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
  "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
  "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
)
$regFindings = @()
foreach ($k in $runKeys) {
  try {
    if (Test-Path $k) {
      Get-ItemProperty -Path $k | Get-Member -MemberType NoteProperty | ForEach-Object {
        $name = $_.Name
        $val  = (Get-ItemProperty -Path $k -Name $name).$name
        $regFindings += [pscustomobject]@{ Hive = $k; Name = $name; Value = $val }
      }
    }
  } catch {}
}
$regFindings | Export-Csv -Path (Join-Path $EvidenceRoot "autoruns.csv") -NoTypeInformation -Encoding UTF8

# 4) Scheduled tasks
try {
  $tasks = Get-ScheduledTask | Select-Object TaskName,TaskPath,State,Actions
  $tasks | Export-Csv -Path (Join-Path $EvidenceRoot "scheduled_tasks.csv") -NoTypeInformation -Encoding UTF8
} catch {}

# 5) Services
$services = Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName
$services | Export-Csv -Path (Join-Path $EvidenceRoot "services.csv") -NoTypeInformation -Encoding UTF8
$suspServices = $services | Where-Object {
  $_.PathName -and ($_.PathName.ToLower() -match '\\appdata\\' -or $_.PathName.ToLower() -match '\\temp\\' -or $_.PathName.ToLower() -match '\\users\\')
} | ForEach-Object {
  $_ | Add-Member -NotePropertyName Reason -NotePropertyValue "Service executable in user-writable path" -Force
  $_
}
if ($suspServices) { $suspServices | Export-Csv -Path (Join-Path $EvidenceRoot "suspicious_services.csv") -NoTypeInformation -Encoding UTF8 }

# 6) PowerShell & 4688 logs
try {
  $psFilter = @{LogName='Microsoft-Windows-PowerShell/Operational'; StartTime=(Get-Date).AddDays(-7)}
  $psEvents = Get-WinEvent -FilterHashtable $psFilter -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 4103,4104 } | Select-Object TimeCreated,Id,Message
  $psEvents | Export-Csv -Path (Join-Path $EvidenceRoot "powershell_events.csv") -NoTypeInformation -Encoding UTF8
} catch {}
try {
  $evFilter = @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddDays(-3)}
  $procEvents = Get-WinEvent -FilterHashtable $evFilter -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,Message -First 500
  $procEvents | Export-Csv -Path (Join-Path $EvidenceRoot "security_4688.csv") -NoTypeInformation -Encoding UTF8
} catch {}

# 7) DNS cache + hosts
try { ipconfig /displaydns | Out-File -FilePath (Join-Path $EvidenceRoot "dns_cache.txt") -Encoding UTF8 } catch {}
try { Copy-Item -Path "$env:windir\system32\drivers\etc\hosts" -Destination (Join-Path $EvidenceRoot "hosts") -Force -ErrorAction SilentlyContinue } catch {}

# 8) Quick file sweep
$searchPaths = @(
  "$env:USERPROFILE\AppData\Local\Temp",
  "$env:USERPROFILE\AppData\Roaming",
  "$env:PROGRAMDATA",
  "C:\Windows\Temp"
) | Where-Object { Test-Path $_ }

$fileFinds = @()
foreach ($p in $searchPaths) {
  try {
    Get-ChildItem -Path $p -Recurse -ErrorAction SilentlyContinue |
      Where-Object { -not $_.PSIsContainer } |
      Sort-Object LastWriteTime -Descending | Select-Object -First 500 | ForEach-Object {
        $ext  = $_.Extension.ToLower()
        $name = $_.Name.ToLower()
        if ($ext -in '.exe','.dll','.scr','.bat','.ps1','.vbs') { $fileFinds += $_ }
        elseif ($name -match '(cred|password|login|cookie)')     { $fileFinds += $_ }
      }
  } catch {}
}

$collectedFiles = @()
foreach ($f in $fileFinds | Select-Object -Unique -First 200) {
  $copied = File-SafeCopy -src $f.FullName -dstRoot $filesDir
  $collectedFiles += [pscustomobject]@{
    OriginalPath  = $f.FullName
    Size          = $f.Length
    LastWrite     = $f.LastWriteTime
    EvidencePath  = $copied
    SHA256        = $null
    KnownBadMatch = $false
  }
}

# 9) Hashes (optional)
if ($ComputeHashes) {
  foreach ($cf in $collectedFiles) {
    if ($cf.EvidencePath -and (Test-Path $cf.EvidencePath)) {
      try {
        $h = Get-FileHash -Path $cf.EvidencePath -Algorithm SHA256
        $cf.SHA256 = $h.Hash
        if ($knownBad.ContainsKey($h.Hash.ToLower())) { $cf.KnownBadMatch = $true }
      } catch { $cf.SHA256 = "ERROR" }
    }
  }
}
$collectedFiles | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $EvidenceRoot "collected_files.json") -Encoding UTF8

# 10) IOCs (descriptions + confidence)
$iocs = @()

# Processes
foreach ($sp in $suspiciousProcs) {
  $conf = "Medium"
  if ($sp.ExecutablePath -and ($sp.ExecutablePath.ToLower() -match '\\appdata\\' -or $sp.ExecutablePath.ToLower() -match '\\temp\\')) { $conf = "High" }
  $evidencePath = if ($sp.PSObject.Properties['EvidencePath']) { $sp.EvidencePath } else { $null }
  $desc = "Process '$($sp.Name)' (PID $($sp.ProcessId)) running from '$($sp.ExecutablePath)'. Reason: $($sp.Reason). Review parent PID $($sp.ParentPID) and command line."
  $iocs += [pscustomobject]@{
    Type        = "Process"
    Value       = "$($sp.Name) (PID $($sp.ProcessId))"
    Description = $desc
    Confidence  = $conf
    Evidence    = $evidencePath
  }
}

# Network
foreach ($e in $externalEstablished) {
  $OwningPid = $e.OwningProcess
  $proc = $procList | Where-Object { $_.ProcessId -eq $OwningPid } | Select-Object -First 1
  $pname = if ($proc) { $proc.Name } else { "" }
  $desc = "Established external connection $($e.Remote) owned by PID $OwningPid ($pname). External egress may indicate C2/exfiltration."
  $iocs += [pscustomobject]@{
    Type        = "Network"
    Value       = $e.Remote
    Description = $desc
    Confidence  = "Medium"
    Evidence    = $netCsvPath
  }
}

# Registry autoruns
foreach ($r in $regFindings) {
  $valL = ($r.Value | Out-String).ToLower()
  $conf = if ($valL -match '\\appdata\\' -or $valL -match '\\temp\\') { "High" } else { "Medium" }
  $desc = "Autorun '$($r.Name)' in $($r.Hive) with value '$($r.Value)'. Persistence via Run keys is common for commodity infostealers."
  $iocs += [pscustomobject]@{
    Type        = "Registry"
    Value       = "$($r.Hive)\$($r.Name) -> $($r.Value)"
    Description = $desc
    Confidence  = $conf
    Evidence    = (Join-Path $EvidenceRoot "autoruns.csv")
  }
}

# Services
foreach ($ss in $suspServices) {
  $iocs += [pscustomobject]@{
    Type        = "Service"
    Value       = "$($ss.Name) : $($ss.PathName)"
    Description = "Service executable in user-writable path - potential persistence."
    Confidence  = "High"
    Evidence    = (Join-Path $EvidenceRoot "suspicious_services.csv")
  }
}

# Files
foreach ($cf in $collectedFiles) {
  $conf = if ($cf.KnownBadMatch) { "High" } elseif ($cf.SHA256 -and $cf.SHA256 -ne "ERROR") { "Medium" } else { "Low" }
  $why  = if ($cf.KnownBadMatch) { "SHA256 matched supplied known-bad list." } else { "Collected from suspicious location/extension." }
  $desc = "File '$($cf.OriginalPath)' collected for analysis. $why"
  $val  = if ($cf.SHA256 -and $cf.SHA256 -ne "ERROR") { "$($cf.OriginalPath) | SHA256=$($cf.SHA256)" } else { $cf.OriginalPath }
  $iocs += [pscustomobject]@{
    Type        = "File"
    Value       = $val
    Description = $desc
    Confidence  = $conf
    Evidence    = $cf.EvidencePath
  }
}

# 11) Master JSON
$reportObj = [pscustomobject]@{
  Metadata              = $meta
  ProcessesSuspicious   = $suspiciousProcs
  NetworkExternal       = $externalEstablished
  Autoruns              = $regFindings
  SuspiciousServices    = $suspServices
  CollectedFiles        = $collectedFiles
  IOCs                  = $iocs
  Notes                 = "Heuristics-based hunt. False positives likely. Validate with deeper triage."
}
$jsonPath = [System.IO.Path]::ChangeExtension($OutputHtmlPath, ".json")
$reportObj | ConvertTo-Json -Depth 8 | Out-File -FilePath $jsonPath -Encoding UTF8 -Force

# 12) HTML
$css = @"
<style>
body { font-family: Arial, Helvetica, sans-serif; padding: 20px; }
h1,h2 { color: #2b6cb0; }
table { border-collapse: collapse; width: 100%; margin-bottom: 18px; }
th,td { border: 1px solid #ddd; padding: 8px; font-size: 12px; }
th { background:#f2f6fb; text-align:left; }
.small { font-size:10px; color:#666; }
code, pre { font-family: Consolas, monospace; font-size: 12px; white-space: pre-wrap; }
</style>
"@

function Html-Table($objs, $title) {
  if (-not $objs -or ($objs | Measure-Object).Count -eq 0) { return "<h3>$title</h3><p>None found.</p>" }
  $cols = ($objs | Select-Object -First 1).psobject.Properties.Name
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append("<h3>$title</h3><table><thead><tr>")
  foreach ($c in $cols) { [void]$sb.Append("<th>$c</th>") }
  [void]$sb.Append("</tr></thead><tbody>")
  foreach ($o in $objs) {
    [void]$sb.Append("<tr>")
    foreach ($c in $cols) {
      $v = $o.$c; if ($null -eq $v) { $v = "" }
      $safe = [System.Web.HttpUtility]::HtmlEncode([string]$v)
      [void]$sb.Append("<td>$safe</td>")
    }
    [void]$sb.Append("</tr>")
  }
  [void]$sb.Append("</tbody></table>")
  return $sb.ToString()
}

$summary = @{
  SuspiciousProcesses = ($suspiciousProcs | Measure-Object).Count
  ExternalConnections = ($externalEstablished | Measure-Object).Count
  SuspiciousServices  = ($suspServices | Measure-Object).Count
  SuspiciousFiles     = ($collectedFiles | Measure-Object).Count
  IOCs                = ($iocs | Measure-Object).Count
}

$html = @()
$html += "<html><head><meta charset='utf-8'><title>Infostealer Hunt Report - $Hostname - $ts</title>$css</head><body>"
$html += "<h1>Infostealer Hunt Report (PowerShell-only)</h1>"
$html += "<p class='small'>Generated: $($meta.CollectedAt) — Host: $($meta.Hostname) — User: $($meta.User) — OS: $($meta.OS) — LastBoot: $($meta.LastBoot)</p>"
$html += "<h2>Summary</h2><ul>"
$html += "<li>Suspicious processes: $($summary.SuspiciousProcesses)</li>"
$html += "<li>External (non-private) established connections: $($summary.ExternalConnections)</li>"
$html += "<li>Suspicious services: $($summary.SuspiciousServices)</li>"
$html += "<li>Suspicious files collected: $($summary.SuspiciousFiles)</li>"
$html += "<li>Total IOCs identified: $($summary.IOCs)</li>"
$html += "</ul>"
$html += "<p class='small'>Evidence root: $EvidenceRoot</p>"

$html += Html-Table ($iocs | Select-Object Type,Value,Description,Confidence,Evidence) "Indicators of Compromise (IOCs)"
$html += Html-Table ($suspiciousProcs | Select-Object Name,ProcessId,ExecutablePath,ParentPID,Reason,EvidencePath) "Suspicious Processes"
$html += Html-Table ($externalEstablished | Select-Object Local,Remote,State,OwningProcess) "External Established Connections"
$html += Html-Table ($suspServices | Select-Object Name,DisplayName,State,StartMode,PathName,Reason) "Suspicious Services"
$html += Html-Table ($regFindings | Select-Object Hive,Name,Value) "Autoruns (Run Keys)"
if ($ComputeHashes) {
  $html += Html-Table ($collectedFiles | Select-Object OriginalPath,EvidencePath,Size,LastWrite,SHA256,KnownBadMatch) "Collected Files (with hashes)"
} else {
  $html += Html-Table ($collectedFiles | Select-Object OriginalPath,EvidencePath,Size,LastWrite) "Collected Files"
}

$html += "<h2>Raw Artifacts</h2><ul>"
$html += "<li><code>processes.csv</code>, <code>network_connections.csv</code>, <code>autoruns.csv</code>, <code>services.csv</code>, <code>scheduled_tasks.csv</code></li>"
$html += "<li><code>powershell_events.csv</code>, <code>security_4688.csv</code>, <code>dns_cache.txt</code>, <code>hosts</code></li>"
$html += "<li><code>collected_files.json</code>, master JSON: <code>$([System.Web.HttpUtility]::HtmlEncode($jsonPath))</code></li>"
$html += "</ul>"

$html += "<h2>Analyst Notes & Next Steps</h2><ol>"
$html += "<li>Validate High confidence IOCs first; isolate the host if confirmed.</li>"
$html += "<li>Acquire memory & full disk images with approved tools (this script doesn’t capture RAM).</li>"
$html += "<li>Correlate external connections with proxy/DNS; check for credential & cookie theft.</li>"
$html += "<li>Broaden persistence hunt: WMI, Startup folders, odd Scheduled Tasks, firewall rules, GPO autoruns.</li>"
$html += "</ol>"
$html += "<p class='small'>Heuristics-based. Expect false positives. Use with EDR/SIEM and forensic best practices.</p>"
$html += "</body></html>"

$html -join "`n" | Out-File -FilePath $OutputHtmlPath -Encoding UTF8 -Force

# 13) Zip evidence
$evidenceZip = Join-Path (Split-Path $EvidenceRoot -Parent) ("{0}.zip" -f (Split-Path $EvidenceRoot -Leaf))
if ($ZipEvidence) {
  try {
    if (Test-Path $evidenceZip) { Remove-Item $evidenceZip -Force -ErrorAction SilentlyContinue }
    Compress-Archive -Path (Join-Path $EvidenceRoot '*') -DestinationPath $evidenceZip -Force
  } catch { Write-Warning "Failed to create ZIP: $evidenceZip. Error: $_" }
}

# Console summary
Write-Host "HTML report: $OutputHtmlPath"
Write-Host "JSON report: $jsonPath"
Write-Host "Evidence dir: $EvidenceRoot"
if ($ZipEvidence) { Write-Host "Evidence ZIP : $evidenceZip" }
Write-Host "Suspicious Processes: $($summary.SuspiciousProcesses); External Conns: $($summary.ExternalConnections); Suspicious Files: $($summary.SuspiciousFiles); IOCs: $($summary.IOCs)"

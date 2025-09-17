# InfostealerHunt_PSOnly

A **PowerShell-only forensic triage script** for hunting infostealer activity on Windows endpoints.  
The script collects evidence, highlights IOCs, and generates both **human-readable (HTML)** and **machine-readable (JSON)** reports.

---

##  Contents
- **InfostealerHunt_PSOnly.ps1** — PowerShell-only hunt & evidence collection script  
- **Produced outputs (after run):**
  - `HuntReport.html` — human-readable report (summary + IOC table)  
  - `HuntReport.json` — machine-readable artifact (master JSON)  
  - `Evidence\` — evidence folder with CSVs, copied files, and logs  
  - `Evidence.zip` — compressed evidence package (optional)  

---

##  Prerequisites
- Windows host (the target of the triage).  
- Administrator privileges (required to read many logs and copy files).  
- PowerShell **5.1 or later** (Windows 10/Server 2016+).  
- Enough free disk space at the chosen `EvidenceRoot` to copy suspicious files (a few hundred MB typical).  
- *(Optional)* `known_bad_sha256.txt` file (one SHA256 per line) if you want hash matching.  

---

##  How to Save the Script
1. Copy the full script text into a text file.  
2. Save as:  
```

C:\InfostealerHunt\_PSOnly.ps1

````

---

##  How to Run (Single Host)

### Open PowerShell as Administrator
- Start Menu → Windows PowerShell → **Right-click** → *Run as Administrator*.

### Option 1: Run with Bypass flag
```powershell
PowerShell -ExecutionPolicy Bypass -File "C:\InfostealerHunt_PSOnly.ps1" `
-OutputHtmlPath "C:\Users\Administrator\Desktop\HuntReport.html" `
-EvidenceRoot   "C:\Users\Administrator\Desktop\Evidence"


### Option 2: Run inside elevated session

```powershell
cd C:\
.\InfostealerHunt_PSOnly.ps1 `
  -OutputHtmlPath "C:\Users\Administrator\Desktop\HuntReport.html" `
  -EvidenceRoot   "C:\Users\Administrator\Desktop\Evidence"
```

### Console Output

```
HTML report: C:\Users\Administrator\Desktop\HuntReport.html
JSON report: C:\Users\Administrator\Desktop\HuntReport.json
Evidence dir: C:\Users\Administrator\Desktop\Evidence
Evidence ZIP : C:\Users\Administrator\Desktop\Evidence.zip
Suspicious Processes: X; External Conns: Y; Suspicious Files: Z; IOCs: N
```

---

##  Script Parameters

* `-OutputHtmlPath` *(string)* — where to save the HTML report.
  *Default*: `.\InfostealerReport_<hostname>_<ts>.html`
* `-EvidenceRoot` *(string)* — folder to store evidence.
  *Default*: `C:\InfostealerEvidence_<hostname>_<ts>`
* `-ComputeHashes` *(switch)* — compute SHA256 for copied files.
* `-KnownBadHashesFile` *(string)* — optional path to a file of SHA256 hashes (one per line) to flag known bad files.
* `-ZipEvidence` *(switch)* — create a ZIP of the evidence folder.

**Example:**

```powershell
.\InfostealerHunt_PSOnly.ps1 `
  -OutputHtmlPath "C:\Users\Administrator\Desktop\HuntReport.html" `
  -EvidenceRoot   "C:\Users\Administrator\Desktop\Evidence" `
  -KnownBadHashesFile "C:\intel\known_bad_sha256.txt"
```

---

##  What the Script Collects

* **Processes** (CSV) with heuristics to detect suspicious ones (executables in AppData/Temp, missing paths, `.tmp` names).
* **Network connections** (CSV), highlighting external (non-private) established connections.
* **Registry Run keys** (autoruns).
* **Scheduled tasks** (CSV).
* **Services** (CSV), plus suspicious services running from user-writable paths.
* **Event logs**:

  * PowerShell ScriptBlock logs (if present).
  * Security 4688 (process creation events).
* **DNS cache** (`dns_cache.txt`) and the system `hosts` file.
* **File sweep**: suspicious executables/scripts from `AppData`, `Temp`, and `ProgramData`.
* **Hashes**: SHA256 for collected files.
* **Reports**: JSON master + HTML summary of IOCs with Low/Medium/High confidence scores.

---

##  Interpreting the HTML Report

* **Summary** — quick counts of suspicious items.
* **IOCs** — table with Type, Value, Description, Confidence, and Evidence path.
* **Suspicious Processes** — detailed list, including copied executables if available.
* **External Connections** — review process owners for each external connection.
* **Persistence (Services/Autoruns/Files)** — verify legitimacy of autoruns and services.

---

##  Triage Checklist

1. Start with **High-confidence IOCs**.
2. If a **file IOC** → analyze the copy in `Evidence\files\` (hash check, sandbox).
3. If a **service/autorun IOC** → investigate the binary path and timestamps.
4. If a **network IOC** → correlate with proxy/DNS logs.
5. If confirmed malicious → isolate host, capture RAM/disk images, escalate.
6. If uncertain → collect a full forensic image for deeper analysis.

---

##  Chain of Custody

* Evidence is stored in `EvidenceRoot`.
* Move or store securely (e.g., forensic share).
* Do not execute suspicious binaries on your analyst workstation.
* `metadata.json` contains collection context (hostname, user, timestamp).

---

##  Common Errors & Fixes

* **`Cannot overwrite variable Host`**

  * Cause: script used `$host` (reserved).
  * Fix: use `$Hostname`.

* **`Cannot overwrite variable PID`**

  * Cause: script used `$pid` (reserved).
  * Fix: use `$OwningPid` / `$nsPid`.

* **`Property 'EvidencePath' not found`**

  * Cause: StrictMode error when accessing missing property.
  * Fix: initialize optional properties (`EvidencePath`, `SHA256`, `KnownBadMatch`).

* **`Access denied` reading logs**

  * Fix: Run PowerShell as Administrator (domain admin may be required).

* **Long path errors**

  * Fix: Script falls back to `robocopy` (ensure available).

---

##  Security & Privacy Notes

* Run only with **proper authorization**.
* Evidence may contain credentials or PII — handle securely.
* Do not upload evidence to public services without approval.

---

##  Customization Ideas

* Add memory capture step (DumpIt, FTK Imager).
* Integrate with EDR/SIEM APIs for telemetry enrichment.
* Auto-submit suspicious hashes/files to an internal malware sandbox.
* Run remotely across hosts via `Invoke-Command`.

---

##  Example Use Cases

* **Single triage**: run locally, review `HuntReport.html`, deliver `Evidence.zip` to forensics.
* **Daily triage**: use as a quick validation step before full imaging.

---

##  Support / Troubleshooting

If you hit an error:

1. Copy the **red error text**.
2. Note the PowerShell command and parameters you used.
3. Share details (omit sensitive paths/data).

---

##  License & Attribution

* Use internally per your organization’s policies.
* Adapt for SOC playbooks as needed.
* **Authorship**: provided by #Y.Stan.
* **No warranty** — use at your own risk.





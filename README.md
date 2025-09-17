```markdown
# InfostealerHunt_PSOnly

A **PowerShell-only forensic triage script** for hunting infostealer activity on Windows endpoints.  
The script collects evidence, highlights IOCs, and generates both **human-readable** and **machine-readable** reports.


## 📂 Contents
- **InfostealerHunt_PSOnly.ps1** — PowerShell-only hunt & evidence collection script  
- **Produced outputs (after run):**
  - `HuntReport.html` — human-readable report (summary + IOC table)  
  - `HuntReport.json` — machine-readable artifact (master JSON)  
  - `Evidence\` — evidence folder with CSVs, copied files, and logs  
  - `Evidence.zip` — compressed evidence package (optional)  

---

## ⚙️ Prerequisites
- Windows host (the target of the triage).  
- Administrator privileges (needed to read logs and copy files).  
- PowerShell **5.1 or later** (Windows 10/Server 2016+).  
- Enough free disk space at the chosen `EvidenceRoot` (a few hundred MB typical).  
- *(Optional)* `known_bad_sha256.txt` file (one SHA256 per line) for hash matching.  


## 💾 How to save the script
1. Copy the full script text into a text file.  
2. Save as:  
```

C:\InfostealerHunt\_PSOnly.ps1

````

## ▶️ How to run (single host)

### Open PowerShell as Administrator
- Start Menu → Windows PowerShell → **Right-click** → *Run as Administrator*.

### Option 1: Run with Bypass flag
```powershell
PowerShell -ExecutionPolicy Bypass -File "C:\InfostealerHunt_PSOnly.ps1" `
-OutputHtmlPath "C:\Users\Administrator\Desktop\HuntReport.html" `
-EvidenceRoot   "C:\Users\Administrator\Desktop\Evidence"
````

### Option 2: Run inside elevated session

```powershell
cd C:\
.\InfostealerHunt_PSOnly.ps1 `
  -OutputHtmlPath "C:\Users\Administrator\Desktop\HuntReport.html" `
  -EvidenceRoot   "C:\Users\Administrator\Desktop\Evidence"
```

### Console output

```
HTML report: C:\Users\Administrator\Desktop\HuntReport.html
JSON report: C:\Users\Administrator\Desktop\HuntReport.json
Evidence dir: C:\Users\Administrator\Desktop\Evidence
Evidence ZIP : C:\Users\Administrator\Desktop\Evidence.zip
Suspicious Processes: X; External Conns: Y; Suspicious Files: Z; IOCs: N
```

## ⚡ Script Parameters

* `-OutputHtmlPath` *(string)* — where to save the HTML report.
  *Default*: `.\InfostealerReport_<hostname>_<ts>.html`
* `-EvidenceRoot` *(string)* — folder to store evidence.
  *Default*: `C:\InfostealerEvidence_<hostname>_<ts>`
* `-ComputeHashes` *(switch)* — compute SHA256 for copied files.
* `-KnownBadHashesFile` *(string)* — optional path to SHA256 list of known bad files.
* `-ZipEvidence` *(switch)* — create a ZIP of the evidence folder.

**Example:**

```powershell
.\InfostealerHunt_PSOnly.ps1 `
  -OutputHtmlPath "C:\Users\Administrator\Desktop\HuntReport.html" `
  -EvidenceRoot   "C:\Users\Administrator\Desktop\Evidence" `
  -KnownBadHashesFile "C:\intel\known_bad_sha256.txt"
```

## 🔍 What the script collects

* **Processes** (CSV) + heuristics for suspicious ones (AppData/Temp, missing path, `.tmp` names).
* **Network connections** (CSV), highlighting external established connections.
* **Registry Run keys** (autoruns).
* **Scheduled tasks** (CSV).
* **Services** (CSV) + suspicious services in user-writable paths.
* **Event logs**:

  * PowerShell ScriptBlock logs (if present).
  * Security 4688 (process creation).
* **DNS cache** (`dns_cache.txt`) and `hosts` file.
* **File sweep**: suspicious executables/scripts from `AppData`, `Temp`, `ProgramData`.
* **Hashes**: SHA256 for collected files.
* **Reports**: JSON master + HTML summary (IOCs with Low/Medium/High confidence).


## 🖥️ Interpreting the HTML Report

* **Summary** — quick counts of suspicious items.
* **IOCs** — table with Type, Value, Description, Confidence, Evidence path.
* **Suspicious Processes** — detailed list + copied executables.
* **External Connections** — check process owners.
* **Persistence (Services/Autoruns/Files)** — verify legitimacy.


## ✅ Triage Checklist

1. Start with **High confidence IOCs**.
2. If file IOC → analyze copy in `Evidence\files\` (hash check, sandbox).
3. If service/autorun IOC → investigate binary path + timestamps.
4. If network IOC → correlate with proxy/DNS.
5. If malicious → isolate host, capture RAM/disk images, escalate.
6. If uncertain → collect full forensic image for deeper analysis.


## 🔒 Chain of Custody

* Evidence stored in `EvidenceRoot`.
* Move/store securely (e.g., forensic share).
* Avoid executing suspicious binaries locally.
* Metadata (`metadata.json`) contains collection context.


## 🛠️ Common Errors & Fixes

* **`Cannot overwrite variable Host`**
  Cause: `$host` used (reserved). → Fix: use `$Hostname`.

* **`Cannot overwrite variable PID`**
  Cause: `$pid` used. → Fix: use `$OwningPid` / `$nsPid`.

* **`Property 'EvidencePath' not found`**
  Cause: StrictMode. → Fix: initialize properties (`EvidencePath`, `SHA256`, `KnownBadMatch`).

* **`Access denied` reading logs**
  → Run PowerShell as Administrator.

* **Long path errors**
  → Script falls back to `robocopy` (ensure available).


## 🔐 Security & Privacy Notes

* Run only with **proper authorization**.
* Evidence may contain credentials/PII — handle securely.
* Do not upload evidence to public services without approval.


## 🚀 Customization Ideas

* Add memory capture step (DumpIt, FTK Imager).
* Integrate with EDR/SIEM APIs for telemetry enrichment.
* Auto-submit suspicious hashes/files to internal malware sandbox.
* Run remotely across hosts via `Invoke-Command`.


## 💡 Example Use Cases

* **Single triage**: run locally, review `HuntReport.html`, deliver `Evidence.zip` to forensics.
* **Daily triage**: quick validation step before full imaging.


## 🆘 Support / Troubleshooting

If you hit an error:

1. Copy the **red error text**.
2. Note the PowerShell command and parameters you used.
3. Share details (omit sensitive paths/data).


## 📜 License & Attribution

* Use internally per your organization’s policies.
* Adapt for SOC playbooks as needed.
* **Authorship**: provided by Y.Stan.
* **No warranty** — use at your own risk.


# KunalShield — Complete Technical Documentation

# KunalShield â€” Existing Project Audit

**Audit Date:** 2026-12-15  
**Scope:** Full inspection of `backend/src/`, `frontend/src/`, `package.json`, configuration, and test suites.

---

## 1. Current Application Architecture

KunalShield is structured as a two-folder TypeScript application (`frontend/` and `backend/`) with a lightweight local Windows Security Agent located inside `backend/src/services/agent/`:

- **Frontend (`frontend/`)**: React 18, TypeScript, Vite, Tailwind CSS, Zustand (`authStore`, `securityStore`), TanStack Query, Axios, Socket.IO Client, Recharts, React Hook Form, Zod, Lucide React.
- **Backend (`backend/`)**: Node.js v22, Express 4, TypeScript, Helmet, CORS, `express-rate-limit`, `bcrypt`, `jsonwebtoken`, Socket.IO, Zod, `chokidar`, `onnxruntime-node`.
- **Database (`backend/src/config/database.ts`)**: Currently uses Node.js 22 built-in **SQLite (`node:sqlite` `DatabaseSync`)** at `backend/data/kunalshield.db` (switched from MongoDB in an earlier user request).
- **Local Windows Security Agent (`backend/src/services/agent/agentRunner.ts`)**: Outbound Socket.IO client authenticating with `AGENT_SECRET` to `/agent`, capable of executing typed scan, monitoring, Defender status, and process snapshot commands.

---

## 2. Feature & Implementation Status Audit

### Fully Implemented Features
1. **Authentication & Session Security**: `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout` with `bcrypt` hashing, JWT auth middleware, Zod validation, and rate limiting.
2. **Multi-Layer File Scanning Engine (`fileScanner.ts`, `threatEngine.ts`)**:
   - Quick Scan, Full Scan, and Custom Scan (with native Windows Explorer `OpenFileDialog` picker via `POST /api/scans/pick-folder` and directory browser via `GET /api/scans/browse`).
   - Streaming SHA-256 hashing (`hashService.ts`), magic-byte signature verification & extension spoofing detection.
   - Local known-malware SHA-256 hash database (`hashDatabase.ts`, including EICAR).
   - Built-in YARA rule parser & matcher (`yaraEngine.ts`).
   - Windows PE32/PE32+ static analyzer (`peAnalyzer.ts`) inspecting sections, Shannon entropy, RWX permissions, imports, and Authenticode signature presence.
   - Local ONNX Runtime inference (`onnxInference.ts` + `kunalshield_pe_v1.onnx`) on 12 EMBER-inspired static PE features.
   - Live Socket.IO progress (`scan:started`, `scan:progress`, `scan:file-scanned`, `scan:threat-detected`, `scan:completed`, `scan:cancelled`) and cancellation.
3. **Real-Time Folder Protection & Ransomware Early-Warning**:
   - Chokidar user-space monitoring (`folderMonitor.ts`) with debouncing, write-stability checks, and `monitoringEvents` persistence.
   - Sliding-window ransomware heuristic detector (`ransomwareDetector.ts`) + safe isolated dummy-file simulation (`POST /api/monitoring/ransomware-test`).
4. **Encrypted Quarantine Vault (`quarantineService.ts`)**:
   - AES-256-GCM encryption with Windows DPAPI-protected master key and `icacls` directory ACLs.
   - Pre/post-move SHA-256 verification, live integrity check (`GET /api/quarantine/:id`), re-scan before restore with explicit confirmation, and confirmed permanent deletion.
5. **Microsoft Defender Integration (`defenderService.ts`)**:
   - Read-only `Get-MpComputerStatus` / `Get-MpPreference` / `Get-MpThreatDetection` + detached `Start-MpScan` trigger.
6. **Basic Activity Monitor (`activityMonitor.ts`)**:
   - Snapshots `Win32_Process` and `HKCU`/`HKLM` `Run` startup keys for suspicious paths and Office-to-script parent-child chains.

### Partially Implemented / Basic Areas
1. **Database Divergence**: Master Prompt specifies MongoDB (official `mongodb` driver, `MONGODB_URI` in `backend/.env`), whereas the current workspace uses local SQLite (`node:sqlite`).
2. **UI/UX Theme Divergence**: Master Prompt specifies a dark cybersecurity theme (`#0B1220`, `#101B2B`, `#172438`, `#38BDF8`), whereas the current workspace was recently switched to a light theme (`#F4F7FB`).
3. **Threat Center (`ThreatCenter.tsx`)**: Lists threats and allows Quarantine/Ignore, but lacks a rich **Threat Investigation Drawer** (showing full PE section/import breakdown, YARA matched strings, AI feature contributions, file size, file type, and linked scan history) and lacks date/file-type filters.
4. **Hash Cache in `fileScanner.ts`**: `hashCache` is populated during a scan (`hashCache.set(...)`) but not yet read to skip redundant re-analysis of identical files.
5. **Security Recommendations**: No dedicated Security Recommendations / Posture Score engine or page exists yet.
6. **Vulnerability Assessment**: No dedicated check for pending Windows updates, UAC/BitLocker/SmartScreen/Firewall posture, or outdated software inventory.
7. **Web & Network Security**: No URL/phishing reputation analyzer, Windows Firewall status/rules viewer, or active network connection/listening port inspector.
8. **Privacy & System Health**: No secure File Shredder (multi-pass overwrite for sensitive user files) or privacy/telemetry posture audit.
9. **Performance / Event Loop**: `analyzeFile()` runs `analyzePEBuffer()` and `yaraEngine.scanBuffer()` on the main Node.js event loop rather than a worker pool or chunked yielding.

### Fake or Placeholder Functionality
- **None found.** All dashboard statistics, scan counts, quarantine records, and Defender statuses come from real database records, filesystem operations, or PowerShell/CIM queries.

---

## 3. Feature Comparison Matrix

| Feature | Existing Implementation | Professional Product Benchmark | Required Improvement | Priority |
|---|---|---|---|---|
| **Security Dashboard & Posture** | Basic 2x2 action grid + 4 metric cards + 2 charts | Protection Score, module health grid, actionable recommendations | Add Security Posture Score, Protection Module Status, and Actionable Recommendations widget | **High** |
| **File Scanner & Pipeline** | Recursive Quick/Full/Custom + Hash/YARA/PE/ONNX | Fast multi-threaded scanning, duplicate skip, rich reports | Utilize `hashCache` for identical files, add concurrent scan guard & non-blocking yielding | **High** |
| **Threat Center** | Filter by severity/status + basic explanation list | Deep investigation drawer, PE/YARA/AI evidence, date/type filters | Add Threat Investigation Drawer (PE, YARA, AI breakdown) + date & file-type filters | **High** |
| **Quarantine Vault** | AES-256-GCM + DPAPI + verify/restore/delete | Full metadata, integrity audit, safe restore, file shredder option | Add secure File Shredder utility & quarantine threat detail link | **Medium** |
| **Security Recommendations** | Missing | One-click posture checks (Defender, updates, folders, startup) | Build real Security Recommendations engine & page backed by live OS checks | **High** |
| **Vulnerability Assessment** | Missing | Missing OS patches, UAC, SmartScreen, BitLocker, app audit | Build Windows Vulnerability & Configuration Assessment via read-only CIM/PowerShell | **High** |
| **Network & Firewall Security** | Missing | Firewall profile status, active ports/connections, intrusion alerts | Build Windows Firewall status & active TCP/listening port monitor (read-only) | **Medium** |
| **Web Protection** | Missing | Phishing URL check, malicious domain check, browser extension | Build local URL/Phishing heuristic & blocklist analyzer (label browser extension as future) | **Medium** |
| **Privacy & System Health** | Missing | File shredder, startup impact, privacy posture | Build secure multi-pass File Shredder (for user-selected files) & Privacy Audit | **Medium** |
| **Activity Monitor** | On-demand process & Run key snapshot | Continuous correlation, process risk scoring, timeline | Add scheduled tasks inspection, process risk scoring, and auto-refresh correlation | **Medium** |
| **Documentation (`docs/`)** | Only root `README.md` | Full architecture, audit, competitor, roadmap & test docs | Create all 8 required documents in `docs/` | **High** |


---

# Competitor Product Research & Reverse-Engineering Analysis

**Legal & Technical Boundary:** This analysis is based strictly on publicly observable product documentation, official feature descriptions, and user-facing workflows. No proprietary binaries were decompiled, no licensing was bypassed, and no brand assets or proprietary code are reused.

---

## 1. Product A: McAfee Total Protection
**Official Reference:** https://www.mcafee.com/en-in/antivirus/mcafee-total-protection.html

### Observed UX & Workflows
- **Protection Score & Central Hub:** Immediately displays a unified device protection score and surfaces actionable recommendations (e.g., disabled firewall, pending updates, unconfigured modules).
- **Scanner Workflow:** Offers Quick Scan, Full Scan, and Custom Scan with clear progress indicators, remaining/elapsed feedback, and post-scan remediation prompts.
- **Advanced Firewall:** Displays firewall state (On/Off), network traffic monitoring, and app-level network rules.
- **Web Protection (WebAdvisor) & Scam Protection:** Evaluates URLs before navigation, flags phishing/scam links, and rates search results.
- **File Shredder:** Permanently overwrites sensitive user files so recovery tools cannot restore them.

### Technical Requirements & KunalShield Mapping
- **Protection Score & Recommendations:** Implementable in existing backend + Windows agent (read-only OS & app config checks).
- **Firewall Viewer:** Requires Windows PowerShell (`Get-NetFirewallProfile`) via backend/agent.
- **Web Protection (Full Browser Interception):** Requires a browser extension; however, an on-demand **Phishing & Malicious URL Analyzer** is implementable in the MERN backend.
- **File Shredder:** Implementable in backend/agent via multi-pass random/zero file overwrite + unlink with explicit user confirmation.

---

## 2. Product B: Bitdefender Total Security
**Official Reference:** https://www.bitdefender.com/en-in/consumer/total-security

### Observed UX & Workflows
- **Layered Defense Presentation:** Groups protection into clear pillars (Antivirus, Advanced Threat Defense, Multi-Layer Ransomware Protection, Vulnerability Assessment, Firewall).
- **Advanced Threat Defense (ATD):** Monitors active processes for behavioral indicators (code injection, registry persistence, driver loading) and assigns a cumulative danger score.
- **Vulnerability Assessment:** One-click scan checking missing Windows updates, weak system settings, and outdated/vulnerable applications.
- **Multi-Layer Ransomware Protection:** Protects critical user folders (Documents, Pictures, Desktop) and correlates rapid file modification/renaming.

### Technical Requirements & KunalShield Mapping
- **Layered Detection Pipeline:** Already partially implemented (Hash + YARA + PE + ONNX AI); can be surfaced more clearly in Threat Center & Dashboard.
- **Vulnerability Assessment:** Implementable via Windows PowerShell/CIM (`Get-HotFix`, UAC registry check, BitLocker status, Defender status, installed software list).
- **Behavioral Scoring:** Can enhance `activityMonitor.ts` with cumulative process risk scoring and scheduled task checks.

---

## 3. Product C: Norton 360
**Official Reference:** https://in.norton.com/products/norton-360

### Observed UX & Workflows
- **Device Security Separation:** Clearly separates core Device Security (Antivirus, Smart Firewall, Real-Time Protection) from Privacy/Identity services (VPN, Password Manager, Dark Web Monitoring, SafeCam).
- **Smart Firewall & IPS:** Monitors inbound/outbound connections and alerts on anomalous network activity.
- **SafeCam & Dark Web Monitoring:** Alerts on unauthorized webcam access or leaked email credentials.

### Technical Requirements & KunalShield Mapping
- **Clear Module Categorization:** Adopt Norton's clean separation between Core Protection, Network/Web Security, and Privacy/System Health in KunalShield's sidebar and Security Center.
- **VPN / Dark Web Monitoring / Password Manager:** Out of scope for a self-hosted personal MERN antivirus without third-party cloud infrastructure.

---

## 4. Product D: Malwarebytes Premium
**Official Reference:** https://www.malwarebytes.com/premium

### Observed UX & Workflows
- **Modern Threat Focus:** Emphasizes ransomware, exploit mitigation, scam/phishing URLs, and PUPs (Potentially Unwanted Programs) alongside traditional malware.
- **Detection History & Reports:** Clean, filterable detection reports explaining *why* an item was flagged (category, location, action taken).
- **Browser Guard:** Blocks malicious URLs, trackers, and in-browser cryptominers.

### Technical Requirements & KunalShield Mapping
- **Explainable Threat Investigation:** Adopt Malwarebytes-style detailed Threat Reports showing detection method, evidence, hash, and remediation history.
- **Browser Guard:** Full in-browser blocking requires a browser extension (out of scope for core MERN app, clearly documented), while URL/phishing heuristic & blocklist inspection is implementable in KunalShield's Web Protection module.

---

## 5. Summary of Features Worth Adopting vs. Out of Scope

### Worth Adopting into KunalShield
1. **Unified Security Posture Score & Actionable Recommendations** (McAfee / Bitdefender).
2. **One-Click Windows Vulnerability & Configuration Assessment** (Bitdefender).
3. **Deep Threat Investigation Drawer with Layered Evidence** (Bitdefender / Malwarebytes).
4. **Windows Firewall & Active Network Connection Inspector** (McAfee / Norton).
5. **On-Demand Phishing & Malicious URL Analyzer** (McAfee / Malwarebytes).
6. **Secure Multi-Pass File Shredder & Privacy Posture Audit** (McAfee).

### Out of Scope (Clearly Documented)
- **Kernel-mode minifilter drivers / pre-execution blocking** (requires signed Windows kernel C/C++ driver).
- **Commercial VPN, Password Manager, Dark Web Breach APIs** (requires external paid infrastructure).
- **Full Browser Extension (`WebAdvisor` / `Browser Guard`)** (requires separate browser extension project; KunalShield provides backend URL analysis and documents extension integration as future work).


---

# Feature Gap Analysis â€” KunalShield vs. Industry Benchmarks

| Capability Area | Current State in KunalShield | Gap vs. Benchmark | Implementation Feasibility |
|---|---|---|---|
| **Security Posture & Recommendations** | Basic protection status text on Dashboard | Missing weighted posture score, module health summary, and actionable OS/app recommendations | **Implementable** (MERN + read-only Windows PowerShell/CIM checks) |
| **Threat Investigation** | Threat list with severity/status filter & basic text bullets | Missing detailed Threat Investigation Drawer (PE sections/entropy/imports, YARA matched strings, AI feature weights, file size/type) + date/type filters | **Implementable** (join `threats` with `scanResults` + UI drawer) |
| **Vulnerability Assessment** | Not implemented | Missing Windows patch/hotfix recency, UAC/SmartScreen/BitLocker/Firewall config audit, and installed-app check | **Implementable** (Local Windows Agent / read-only PowerShell) |
| **Network & Firewall Security** | Not implemented | Missing Windows Firewall profile status (Domain/Private/Public) and active TCP connection / listening port monitor | **Implementable** (Windows `Get-NetFirewallProfile` & `Get-NetTCPConnection`) |
| **Web Protection** | Not implemented | Missing phishing/suspicious URL heuristic & domain reputation analyzer | **Implementable** (URL lexical/homograph/TLD/IP heuristics + local blocklist; full browser interception requires extension) |
| **Privacy & File Shredder** | Only quarantine delete (`unlink`) | Missing secure multi-pass File Shredder for sensitive user files and Windows privacy posture checks | **Implementable** (Node.js `fs` random/zero overwrite + unlink with confirmation) |
| **Scanner Performance & Reliability** | `hashCache` populated but unused; no concurrent scan lock | Identical files re-analyzed; two scans can run simultaneously on same user | **Implementable** (reuse `hashCache` + active scan guard + event-loop yielding) |
| **Database & Theme Alignment** | Currently local SQLite (`node:sqlite`) + Light Theme | Master Prompt specifies MongoDB (`mongodb` official driver) + Dark Theme (`#0B1220` / `#38BDF8`) | **Requires User Confirmation** (user previously requested SQLite + Light Theme) |


---

# KunalShield â€” Prioritized 3-Level Implementation Roadmap

## Level 1 â€” Essential Antivirus (Core Foundation)
- **Status:** Implemented (Security Dashboard, Quick/Full/Custom Scans, SHA-256 Hashing, Hash DB, YARA Engine, Threat Center, Quarantine Vault, Scan History, Real-Time Folder Protection, Windows Defender Status, Notifications).
- **Planned Refinements:**
  - **Scanner Optimization (`fileScanner.ts`)**: Reuse `hashCache` for identical clean files (`fileSize` + `sha256`), add per-user concurrent scan lock, and yield to the event loop (`setImmediate`) between files.
  - **Threat Center Enhancements (`threatController.ts`, `ThreatCenter.tsx`)**: Add date-range, detection-type, and file-type filters, plus a slide-over **Threat Investigation Drawer** pulling full PE/YARA/AI evidence from `scanResults`.

## Level 2 â€” Advanced Security Intelligence
- **Security Recommendations Engine (`services/posture/recommendationsService.ts`, `pages/Recommendations.tsx`)**:
  - Evaluates Defender status, signature freshness, real-time folder protection coverage, scan recency, unresolved threats, unusual startup entries, and agent connectivity.
  - Outputs evidence-backed findings with severity, why it matters, and safe recommended actions.
- **Vulnerability Assessment (`services/vulnerability/vulnerabilityService.ts`, `pages/VulnerabilityAssessment.tsx`)**:
  - Uses restricted read-only PowerShell/CIM to inspect Windows Update / HotFix recency, UAC status, Windows SmartScreen, BitLocker encryption status, and Windows Firewall state.
  - Clearly reports what requires elevation or is unavailable on non-Windows hosts.
- **Enhanced Activity Monitor (`services/behavior/activityMonitor.ts`)**:
  - Adds cumulative process risk scoring and Windows Scheduled Task inspection alongside `Win32_Process` and `Run` keys.

## Level 3 â€” Professional Security Experience
- **Web Protection & Phishing URL Analyzer (`services/web/urlAnalyzer.ts`, `pages/WebProtection.tsx`)**:
  - Analyzes URLs locally for IP-based hosts, Punycode/homograph spoofing, suspicious TLDs, credential-harvesting keywords, excessive subdomains, and local malicious domain lists.
  - Clearly documents that automatic in-browser blocking requires a separate browser extension.
- **Network & Firewall Security (`services/network/networkService.ts`, `pages/NetworkSecurity.tsx`)**:
  - Read-only inspection of Windows Firewall profiles (`Domain`, `Private`, `Public`) and active listening/established TCP connections mapped to owning processes (`Get-NetTCPConnection`).
- **Privacy & File Shredder (`services/privacy/shredderService.ts`, `pages/PrivacyHealth.tsx`)**:
  - Secure multi-pass file shredder (3-pass random + zero overwrite before unlink) with strict `sanitizeLocalPath` validation and explicit confirmation dialog.
  - Windows privacy posture summary (telemetry/camera/mic access awareness).
- **Complete `docs/` Suite**:
  - Add `SYSTEM_ARCHITECTURE.md`, `SECURITY_ENGINE.md`, `WINDOWS_AGENT.md`, and `TESTING_REPORT.md` alongside the audit, competitor analysis, gap analysis, and roadmap.


---

# KunalShield â€” System Architecture

## 1. High-Level Three-Part Design

KunalShield is divided into three cooperating components inside a two-folder repository (`frontend/` and `backend/`):

```text
+---------------------------+        HTTPS / REST + Socket.IO        +----------------------------------+
|   React Frontend (Vite)   | <------------------------------------> |     Express + TypeScript API     |
|  - Dark & Light Themes    |   JWT Auth + User-Scoped Rooms         |  - Helmet, CORS, Rate Limiting   |
|  - 19 Security Pages      |                                        |  - Zod Request Validation        |
+---------------------------+                                        |  - Local SQLite (node:sqlite)    |
                                                                     +----------------+-----------------+
                                                                                      |
                                                                     Authenticated /agent Socket.IO
                                                                                      |
                                                                     +----------------v-----------------+
                                                                     |  Local Windows Security Agent    |
                                                                     |  (backend/src/services/agent)    |
                                                                     |  - Chokidar Folder Monitoring    |
                                                                     |  - File Scanner + Quarantine     |
                                                                     |  - Defender / CIM / Firewall     |
                                                                     +----------------------------------+
```

## 2. Database Schema (Local SQLite â€” `node:sqlite`)
Stored at `backend/data/kunalshield.db` with WAL mode (`PRAGMA journal_mode = WAL;`) and indexes on `userId`, `scanId`, `sha256`, `status`, and timestamps:
- `users`, `scans`, `scanResults`, `threats`, `quarantine`, `monitoringEvents`, `settings`, `signatureVersions`, `modelVersions`, `notifications`.
- **Privacy Rule:** No raw file binaries or personal file contents are ever stored in the database.

## 3. API & Real-Time Boundary
- Browser clients never access local filesystems or execute shell commands directly.
- All filesystem, Windows PowerShell/CIM, and DPAPI quarantine operations are strictly parameterized and validated on the backend/agent with `sanitizeLocalPath` and `isSymlinkOrJunction`.


---

# KunalShield â€” Security Engine Documentation

## Layered Analysis Pipeline (`threatEngine.ts`)

Every accessible file is analyzed without ever executing it:

1. **Metadata & Magic Bytes (`hashService.ts`)**:
   - Reads file header magic bytes (`MZ`, `ELF`, `%PDF-`, `PK`, `RAR`, `7z`, `LNK`, etc.) and flags executable extension spoofing.
2. **Streaming SHA-256 & Known Hash Database (`hashDatabase.ts`)**:
   - Computes SHA-256 via `crypto.createHash('sha256')` stream (`64KB` chunks) and checks against the local threat intelligence feed (including EICAR).
   - **Rule:** Absence of a hash match never proves a file is safe.
3. **YARA Signature Matching (`yaraEngine.ts`)**:
   - Parses and evaluates categorized YARA rules (`text`, `hex`, `regex`, `nocase`, `wide`, `ascii`, `uint16(0) == 0x5A4D`, `filesize`, `N of ($*)`).
4. **Windows PE Static Analysis (`peAnalyzer.ts`)**:
   - Parses PE32/PE32+ headers, machine architecture, entry point, Authenticode certificate table presence, section Shannon entropy, RWX permissions, packer section names (`UPX0`, `.aspack`, etc.), and sensitive Windows API imports.
5. **Local ONNX Runtime ML Inference (`onnxInference.ts`, `featureExtractor.ts`)**:
   - Extracts 12 EMBER-inspired static PE features and runs local inference via `onnxruntime-node` using `backend/data/models/kunalshield_pe_v1.onnx`.
   - **Disclaimer:** Model confidence scores are not calibrated infection probabilities.
6. **Additional Modules**:
   - **Ransomware Early-Warning (`ransomwareDetector.ts`)**: Sliding-window burst modification, mass-rename, and suspicious extension heuristics + harmless isolated simulation.
   - **Quarantine (`quarantineService.ts`)**: AES-256-GCM encryption with Windows DPAPI-protected master key and `icacls` directory ACLs, SHA-256 integrity checks, and re-scan before restore.
   - **Web URL Analyzer (`urlAnalyzer.ts`)**: Local lexical/homograph/IP-host/TLD phishing heuristics.
   - **Secure File Shredder (`shredderService.ts`)**: 3-pass cryptographic random + zero overwrite before unlink (blocks Windows system directories).


---

# KunalShield â€” Local Windows Security Agent

**Location:** `backend/src/services/agent/agentRunner.ts` & `agentRegistry.ts`  
**Startup Command:** `cd backend; npm run agent:dev` (or `npm run agent:start` after `npm run build`)

## Responsibilities & Security Model
- Connects **outbound** to `BACKEND_URL/agent` over Socket.IO authenticating with `AGENT_SECRET` and `AGENT_ID`.
- Sends periodic 15-second heartbeats (`monitoringActive`, `monitoredFolders`).
- Accepts only strictly typed, validated commands (`agent:command:scan`, `agent:command:cancel-scan`, `agent:command:defender-status`, `agent:command:activity-snapshot`, `agent:command:monitor-start`, `agent:command:monitor-stop`).
- **Never** accepts arbitrary shell commands or unrestricted filesystem paths.

## Optional Windows Startup Registration
Requires explicit user CLI consent:
```powershell
node dist/services/agent/agentRunner.js --install-startup
# Remove:
node dist/services/agent/agentRunner.js --remove-startup
```

## Known Limitations
- User-space monitoring (Chokidar) detects filesystem changes after/during writes and does **not** claim kernel-level pre-execution blocking.
- Elevated/system process command lines and some Defender/BitLocker queries may be restricted without Administrator privileges.


---

# KunalShield â€” Testing Report

## Test Suites

### 1. Backend Security Engine (`backend/src/__tests__/securityEngine.test.ts`)
- **SHA-256 & Hash DB:** Verifies EICAR SHA-256 (`275a021b...`) and streaming file hashing on disk.
- **Magic Bytes & Spoofing:** Verifies `MZ` executable header detection and extension spoofing flags.
- **YARA Engine:** Verifies built-in EICAR & encoded PowerShell rules and safe handling of malformed rules.
- **PE Static Analysis & ONNX Inference:** Constructs a minimal PE32+ buffer in memory, verifies section/RWX/UPX0 detection, and verifies live `onnxruntime-node` inference using `kunalshield_pe_v1.onnx`.
- **Threat Engine:** Classifies matched signature files as `high`/`critical` and clean text as `clean`.
- **Ransomware Heuristics:** Verifies harmless isolated simulation (`runSafeRansomwareSimulation`) triggers alerts and cleans up temp files, while normal writes do not trigger false positives.
- **Quarantine & Path Safety:** Verifies AES-256-GCM + DPAPI encryption, SHA-256 integrity verification, safe restore with re-scan, and rejection of `..` traversal, UNC paths, and relative paths.

### 2. Backend API, Auth & SQLite Integration (`backend/src/__tests__/api.test.ts`)
- Health check (`/api/health`), JWT auth enforcement, Zod validation errors.
- Full SQLite integration: register, login, dashboard overview, security recommendations (`/api/recommendations`), URL phishing analyzer (`/api/web/analyze`), file shredder safety & execution (`/api/privacy/shred`), and end-to-end live custom scan -> threat detection -> investigation (`/api/threats/:id/investigation`) -> quarantine -> integrity check -> restore.

### 3. Frontend Component & Form Tests (`frontend/src/__tests__/app.test.tsx`)
- Renders `SeverityBadge`, `EmptyState`, `ConfirmDialog`, and `Login` form with React Router + React Testing Library.


---



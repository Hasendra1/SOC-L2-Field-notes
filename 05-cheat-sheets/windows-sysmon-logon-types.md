# Windows Security Investigation Cheat Sheet (Event IDs, Sysmon & Logon Types)

Quick-reference guide for triaging, scoping, and pivoting during Windows and Active Directory incident investigations.

---

## 1. Windows Logon Types (`Event ID 4624` / `4625`)

Always check `LogonType` alongside `IpAddress`, `WorkstationName`, and `AuthenticationPackageName`.

| Type | Name | What It Means | Typical Investigation Context |
| :--- | :--- | :--- | :--- |
| **2** | **Interactive** | User logged in directly at the keyboard/console. | Local physical login or Hyper-V/VMware console access. |
| **3** | **Network** | Accessed a network resource (SMB, RPC, WinRM, IIS, shared folder). | **Most common in lateral movement** (PsExec, WMI, SMB shares, password spraying). |
| **4** | **Batch** | Logon used by Scheduled Tasks. | Check `4698` for malicious scheduled task persistence. |
| **5** | **Service** | A Windows service started under an account. | Normal for `SYSTEM`/`LOCAL SERVICE`; suspicious if a human user account runs a service. |
| **7** | **Unlock** | User unlocked a screen/workstation. | Confirms physical presence or resumed session. |
| **8** | **NetworkCleartext** | Credentials sent in **cleartext** over the network. | Usually IIS Basic Auth or misconfigured apps—high credential-theft risk. |
| **9** | **NewCredentials** | `runas /netonly` or token cloning with alternate creds. | Common with Mimikatz `sekurlsa::pth` (Pass-the-Hash) and lateral movement tools. |
| **10** | **RemoteInteractive** | **RDP** (Remote Desktop) or Terminal Services logon. | Verify source IP is an approved jump box or VPN—prime target for brute force & hands-on-keyboard attacks. |
| **11** | **CachedInteractive** | Logon using cached domain credentials (DC unreachable). | Normal for off-network laptops; rare/suspicious on domain-joined servers. |

---

## 2. Core Windows Security & System Event IDs

### Authentication & Lateral Movement
| Event ID | Log | What It Tells You | What to Check First |
| :--- | :--- | :--- | :--- |
| **4624** | Security | Successful logon | `LogonType`, `TargetUserName`, `IpAddress`, `TargetLogonId` |
| **4625** | Security | Failed logon | `Status`/`SubStatus` (`0xC000006A` = bad password, `0xC0000064` = unknown user), `IpAddress` |
| **4634 / 4647** | Security | Logoff (automated / user-initiated) | Pair with `4624` via `TargetLogonId` to measure session duration |
| **4648** | Security | Logon using **explicit credentials** (`runas`, mapped drive, Pass-the-Hash) | `SubjectUserName` vs. `TargetUserName` and `TargetServerName` |
| **4672** | Security | **Special privileges assigned** (Admin logon) | Match `SubjectLogonId` to `4624` `TargetLogonId` to prove admin session |
| **4768** | Security | Kerberos TGT requested | `IpAddress`, encryption type (`0x17` = RC4/downgrade risk), `Status` |
| **4769** | Security | Kerberos Service Ticket (TGS) requested | Look for `TicketEncryptionType: 0x17` on service accounts (**Kerberoasting**) |
| **4771** | Security | Kerberos pre-authentication failed | High volume = password spraying / brute force |
| **4776** | Security | NTLM credential validation | Used when Kerberos falls back to NTLM (common in Pass-the-Hash) |

### Persistence, Execution & Account Tampering
| Event ID | Log | What It Tells You | What to Check First |
| :--- | :--- | :--- | :--- |
| **4688** | Security | New process created | Requires command-line auditing enabled; check `ParentProcessName` & `CommandLine` |
| **4697** | Security | New service installed (Security log) | `ServiceName`, `ServiceFileName` |
| **7045** | System | New service installed (System log) | Always check `ServiceName` & `ImagePath` (e.g., `PSEXESVC.exe`, encoded PowerShell) |
| **4698** | Security | Scheduled task created | Inspect XML `TaskContent` for suspicious actions/binaries |
| **4720** | Security | User account created | Verify creator (`SubjectUserName`) and ticket/change approval |
| **4728 / 4732** | Security | Member added to Global / Local security group | Watch for additions to `Domain Admins`, `Administrators`, `Remote Desktop Users` |
| **4738** | Security | User account changed | Password changes, `UserAccountControl` flags (e.g., SPN added / pre-auth disabled) |

### Defense Evasion & Log Tampering
| Event ID | Log | What It Tells You | What to Check First |
| :--- | :--- | :--- | :--- |
| **1102** | Security | **Security audit log cleared** | High-severity alert—check `SubjectUserName` and immediately look at neighboring hosts |
| **104** | System | System or Application log cleared | Same as `1102`, outside Security channel |
| **4719** | Security | System audit policy changed | Attackers disable logging before executing noisy actions |

---

## 3. Essential Sysmon Event IDs

| ID | Event Name | What It Captures | Top L2 Hunting / Triage Use Cases |
| :--- | :--- | :--- | :--- |
| **1** | **Process Creation** | Full process path, `CommandLine`, hashes, `ParentImage`, `ProcessGuid` | Office spawning `cmd`/`powershell`, encoded commands, LOLBins (`rundll32`, `mshta`, `certutil`). |
| **2** | **File Creation Time Changed** | Timestomping (modifying `$STANDARD_INFORMATION` creation time) | Malware trying to blend in with older `System32` binaries. |
| **3** | **Network Connection** | Process-to-IP/port mapping (`Image`, `DestinationIp`, `DestinationPort`) | Outbound SMB (`445`) from non-standard tools, C2 beacons, suspicious `powershell.exe` outbound connections. |
| **5** | **Process Terminated** | Process exit timestamp and `ProcessGuid` | Measure how long a suspicious binary stayed alive. |
| **6** | **Driver Loaded** | Kernel driver load + signature status | Unsigned or vulnerable drivers (BYOVD attacks to kill EDR). |
| **7** | **Image Loaded** | DLL loaded into a process | DLL sideloading/hijacking, unmanaged PowerShell loading `clr.dll` / `System.Management.Automation.dll`. |
| **8** | **CreateRemoteThread** | One process creating a thread in another | **Process injection** (e.g., Cobalt Strike, Metasploit injecting into `explorer.exe` or `svchost.exe`). |
| **10** | **Process Access** | One process opening a handle to another | **LSASS dumping** (`TargetImage` ending in `\lsass.exe` with `GrantedAccess` like `0x1010` or `0x1F3FFF`). |
| **11** | **File Create** | New or overwritten files | Droppers writing payloads to `C:\Temp`, `AppData`, `ProgramData`, or `C:\Windows\Temp`. |
| **12 / 13 / 14** | **Registry Events** | Create/Delete, Value Set, Rename | Persistence in `Run`/`RunOnce` keys, Services, IFEO, Winlogon, disabling Defender. |
| **15** | **FileCreateStreamHash** | Alternate Data Streams (ADS) / Zone.Identifier | Mark-of-the-Web (MOTW) showing where a downloaded file came from (URL/domain). |
| **17 / 18** | **Pipe Created / Connected** | Named pipe activity | Default C2/lateral movement pipes (e.g., `psexesvc`, Cobalt Strike `msagent_*`, `postex_*`). |
| **22** | **DNS Query** | Process name + queried domain (`QueryName`) | C2 domains, DGA activity, phishing callbacks tied to the exact process. |
| **23 / 26** | **File Delete** | File deleted (archived in Event 23 / detected in Event 26) | Attacker cleanup / self-deleting droppers. |

---

## 4. Fast Join Keys (L2 Golden Rules)

* **Same Host (Process Chain):** Join on **`ProcessGuid`** (or `ParentProcessGuid` → `ProcessGuid`). **Never trust PID alone**—Windows reuses PIDs quickly.
* **Same Host (Logon Session):** Join `4624` `TargetLogonId` → `4672` `SubjectLogonId` → `4634` `TargetLogonId`.
* **Cross-Host (Lateral Movement):** Logon IDs are **local only**. Join on **`user` + `src_ip` + `target_host` + tight UTC time window (e.g., 2 minutes)**.

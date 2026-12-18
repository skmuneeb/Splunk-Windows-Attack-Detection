# Splunk: Windows Attack Detection Lab

Six SPL detections for common Windows attack behaviors, designed to be validated by simulating the activity with Atomic Red Team in an isolated lab.

## Environment
- Splunk Enterprise (free trial) on one VM
- One Windows 10/11 VM with the Splunk Universal Forwarder
- Windows Security, System and Sysmon logs forwarded to indexes `windows` and `sysmon`
- Splunk Add-on for Microsoft Windows and the Sysmon add-on installed

## Detections

| # | Detection | MITRE ATT&CK | Atomic test |
|---|-----------|--------------|-------------|
| 1 | Brute force by source | T1110 | Failed logons with a script or net use |
| 2 | Successful logon after failures | T1110 | Same as above, then a valid logon |
| 3 | Encoded PowerShell | T1059.001 | T1059.001 |
| 4 | New service installed | T1543.003 | T1543.003 |
| 5 | Security log cleared | T1070.001 | T1070.001 |
| 6 | Lateral movement fan-out | T1021.002 | T1021.002 |

The SPL queries are below, each with tuning notes.

## How to reproduce
1. Install Atomic Red Team on the Windows VM (isolated lab only).
2. Run a test, for example `Invoke-AtomicTest T1070.001`.
3. Confirm the matching search returns the event, then save the search as an alert.
4. Record a screenshot of the search results and the alert configuration.
5. Run the cleanup command for the test.

## Validation log

| Detection | Atomic test run | Result | Date |
|---|---|---|---|
| 1. Brute force | Not yet tested | | |
| 2. Success after failures | Not yet tested | | |
| 3. Encoded PowerShell | Not yet tested | | |
| 4. New service installed | Not yet tested | | |
| 5. Security log cleared | Not yet tested | | |
| 6. Lateral movement | Not yet tested | | |

## Notes
Field names depend on your add-ons. Run `| fieldsummary` on a sample event and adjust names like `user`, `src` and `Logon_Type` to match.

Only run attack simulations in a VM you own and control.

---

## Queries

### 1. Brute force by source

```spl
```Brute force by source (T1110) - alert: every 10 min, search last 15 min```
index=windows EventCode=4625
| bin _time span=10m
| stats count AS failures dc(user) AS accounts values(user) AS targets BY _time, src, ComputerName
| where failures>=10
| sort - failures
```Tuning: exclude scanners and known jump hosts with: | search NOT src IN (10.0.0.5, 10.0.0.6)```
```

### 2. Successful logon after failures

```spl
```Successful logon after repeated failures (T1110) - alert: every 15 min```
index=windows (EventCode=4625 OR EventCode=4624)
| eval outcome=if(EventCode=4625, "fail", "success")
| bin _time span=15m
| stats count(eval(outcome="fail")) AS fails count(eval(outcome="success")) AS successes BY _time, src, user
| where fails>=5 AND successes>=1
```Tuning: ignore machine accounts with: | where NOT like(user, "%$")```
```

### 3. Encoded PowerShell

```spl
```Encoded PowerShell (T1059.001) - Sysmon process creation, EventCode 1```
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| regex CommandLine="(?i)\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"
| table _time host User ParentImage Image CommandLine
```Tuning: allowlist known admin tools and software deployment parent processes.```
```Extension: decode the Base64 string with an eval and a lookup for analyst review.```
```

### 4. New service installed

```spl
```New service installed (T1543.003) - System log 7045 or Security log 4697```
index=windows ((source="WinEventLog:System" EventCode=7045) OR (source="WinEventLog:Security" EventCode=4697))
| table _time ComputerName Service_Name Service_File_Name Service_Type Service_Start_Type
```Tuning: allowlist services installed by approved software; flag binaries in```
```user-writable paths such as C:\Users or C:\ProgramData.```
```

### 5. Security log cleared

```spl
```Security log cleared (T1070.001) - Security 1102, System 104```
index=windows (EventCode=1102 OR (source="WinEventLog:System" EventCode=104))
| stats count latest(_time) AS last_seen BY ComputerName, user
| convert ctime(last_seen)
```This should alert on every occurrence. Clearing logs is rarely legitimate.```
```

### 6. Lateral movement fan-out

```spl
```One account reaching many hosts over the network (T1021.002) - logon type 3```
index=windows EventCode=4624 Logon_Type=3 user!="*$" user!="ANONYMOUS LOGON"
| bin _time span=15m
| stats dc(ComputerName) AS hosts_reached values(ComputerName) AS hosts BY _time, user, src
| where hosts_reached>=4
```Tuning: allowlist backup, monitoring and management accounts.```
```

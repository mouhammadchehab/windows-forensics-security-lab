# Manual Windows Forensic Analysis

## Purpose and Method

This controlled educational dataset was investigated manually on Kali Linux before the Python analyzer was created. The commands below are limited to the actual triage and correlation steps used for this investigation.

The source contained 17 events. Manual review established the event distribution, separated authentication outcomes, correlated the RDP sequence, reviewed process creation, and inspected the PowerShell and scheduled-task evidence.

## Initial Event-ID Triage

```bash
grep -o 'EventID=[0-9]*' windows_events.log | sort | uniq -c | sort -nr
```

Verified result: six Event ID 4688 records, five 4625 records, four 4624 records, one 4104 record, and one 4698 record.

![Manual Event-ID count](../screenshots/manual-event-id-triage.png)

## Authentication Investigation

Review failed logons:

```bash
grep 'EventID=4625' windows_events.log
```

This returned five failed Logon Type 10 attempts against `administrator` from `203.0.113.50`, occurring from 19:10:02 through 19:10:24.

Find the successful logon from the same controlled source:

```bash
grep 'EventID=4624' windows_events.log | grep 'SourceIP=203.0.113.50'
```

This isolated a successful Logon Type 10 event at 19:10:31 for the same account and source. The sequence is consistent with possible RDP brute-force activity followed by a successful RDP logon within the lab data; it does not identify a real attacker.

Review all successful logons:

```bash
grep 'EventID=4624' windows_events.log
```

This preserved comparison context: two MHMD local interactive logons, the administrator RemoteInteractive logon, and a `backupsvc` network logon. The MHMD and `backupsvc` activity was not classified as malicious.

## Administrator Timeline

```bash
grep 'Account=administrator' windows_events.log | sort
```

This joined the authentication sequence to the later process, PowerShell, file-execution, and scheduled-task activity:

- Five failed RDP logons, followed by a successful RDP logon
- `explorer.exe` → `WINWORD.EXE` → `powershell.exe`
- PowerShell `Invoke-WebRequest` activity
- `powershell.exe` → `C:\Users\Public\file.exe`
- Creation of `WindowsUpdateCheck` with an `AtLogon` trigger

![Manual administrator activity and RDP correlation](../screenshots/manual-rdp-bruteforce-investigation.png)

## Process, PowerShell, and Persistence Review

View all process-creation events:

```bash
grep 'EventID=4688' windows_events.log
```

The output included normal comparison processes as well as the relevant administrator chain. `explorer.exe` launching Chrome and Notepad and `services.exe` launching `backup.exe` were not labeled malicious. The `WINWORD.EXE` → `powershell.exe` relationship was treated as suspicious only in the context of the surrounding lab timeline.

View PowerShell script-block evidence:

```bash
grep 'EventID=4104' windows_events.log
```

The single record shows `Invoke-WebRequest` retrieving `http://example.test/file.exe` and writing `C:\Users\Public\file.exe`. Both are controlled lab values; the record does not prove that the domain or file was malicious.

View scheduled-task creation:

```bash
grep 'EventID=4698' windows_events.log
```

The record shows that `WindowsUpdateCheck` was configured to run `C:\Users\Public\file.exe` at user logon. This supports possible persistence configuration, not proof of execution after reboot or a later logon.

## Manual Conclusion

The manual investigation correlated five failed RDP attempts with a later success and then traced the administrator activity through Word, PowerShell, a controlled download, file execution, and scheduled-task creation. The analyzer was written afterward as an educational automation layer to reproduce this focused triage and correlation.

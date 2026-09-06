from collections import Counter, defaultdict
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent.parent / "evidence" / "windows_events.log"

with LOG_FILE.open("r", encoding="utf-8") as file:
    lines = file.readlines()

events = []
event_ids = []

for line in lines:
    parts = line.split()

    event = {
        "raw": line.strip(),
        "date": parts[0],
        "time": parts[1]
    }

    for part in parts:
        if "=" in part:
            key, value = part.split("=", 1)
            event[key] = value.strip('"')

    events.append(event)

    if "EventID" in event:
        event_ids.append(event["EventID"])

event_counts = Counter(event_ids)

print("=" * 70)
print("WINDOWS FORENSIC ANALYZER")
print("=" * 70)

print(f"\nTotal events: {len(events)}")

print("\nEVENT ID COUNTS")

for event_id, count in event_counts.most_common():
    print(f"{event_id}: {count}")

print("\nSUCCESSFUL LOGONS")

for event in events:
    if event.get("EventID") == "4624":
        print(
            f"{event['date']} {event['time']} | "
            f"Account={event.get('Account')} | "
            f"LogonType={event.get('LogonType')} | "
            f"SourceIP={event.get('SourceIP')}"
        )

print("\nFAILED LOGONS")

for event in events:
    if event.get("EventID") == "4625":
        print(
            f"{event['date']} {event['time']} | "
            f"Account={event.get('Account')} | "
            f"LogonType={event.get('LogonType')} | "
            f"SourceIP={event.get('SourceIP')}"
        )

print("\nSUSPICIOUS RDP ACTIVITY")

failed_rdp = defaultdict(int)

for event in events:
    if (
        event.get("EventID") == "4625"
        and event.get("LogonType") == "10"
    ):
        key = (
            event.get("Account"),
            event.get("SourceIP")
        )

        failed_rdp[key] += 1

    elif (
        event.get("EventID") == "4624"
        and event.get("LogonType") == "10"
    ):
        key = (
            event.get("Account"),
            event.get("SourceIP")
        )

        if failed_rdp[key] >= 5:
            account, source_ip = key

            print(
                f"{source_ip}: Possible RDP brute-force activity "
                f"against {account} "
                f"({failed_rdp[key]} failed logons)"
            )

            print(
                f"{source_ip}: Successful RDP logon followed "
                f"the failures at {event['date']} {event['time']}"
            )

print("\nPROCESS CREATION ACTIVITY")

for event in events:
    if event.get("EventID") == "4688":
        print(
            f"{event['date']} {event['time']} | "
            f"Account={event.get('Account')} | "
            f"Parent={event.get('Parent')} | "
            f"Process={event.get('Process')}"
        )

print("\nSUSPICIOUS PROCESS CHAIN")

for event in events:
    if (
        event.get("EventID") == "4688"
        and event.get("Parent") == "WINWORD.EXE"
        and event.get("Process") == "powershell.exe"
    ):
        print(
            f"{event['date']} {event['time']}: "
            f"WINWORD.EXE launched powershell.exe"
        )

    if (
        event.get("EventID") == "4688"
        and event.get("Parent") == "powershell.exe"
        and event.get("Process") == r"C:\Users\Public\file.exe"
    ):
        print(
            f"{event['date']} {event['time']}: "
            f"powershell.exe launched C:\\Users\\Public\\file.exe"
        )

print("\nPOWERSHELL SCRIPT BLOCK ACTIVITY")

for event in events:
    if event.get("EventID") == "4104":
        print(
            f"{event['date']} {event['time']} | "
            f"Account={event.get('Account')}"
        )

        print(f"Raw event: {event['raw']}")

print("\nSCHEDULED TASK / PERSISTENCE ACTIVITY")

for event in events:
    if event.get("EventID") == "4698":
        print(
            f"{event['date']} {event['time']} | "
            f"Account={event.get('Account')} | "
            f"Task={event.get('TaskName')} | "
            f"Program={event.get('Program')} | "
            f"Trigger={event.get('Trigger')}"
        )

        if (
            event.get("Program") == r"C:\Users\Public\file.exe"
            and event.get("Trigger") == "AtLogon"
        ):
            print(
                "Possible persistence: scheduled task is configured "
                "to run the suspicious file at user logon."
            )

print("\nFORENSIC TIMELINE — ADMINISTRATOR")

for event in events:
    if event.get("Account") == "administrator":
        print(event["raw"])

print("\nANALYST SUMMARY")

print(
    "- 203.0.113.50 generated five failed RDP logons "
    "against administrator followed by a successful RDP logon."
)

print(
    "- WINWORD.EXE later launched powershell.exe under "
    "the administrator account."
)

print(
    "- PowerShell executed a script block that downloaded "
    "file.exe to C:\\Users\\Public\\file.exe."
)

print(
    "- PowerShell then launched the downloaded file."
)

print(
    "- A scheduled task named WindowsUpdateCheck was created "
    "to run the same file at logon, indicating possible persistence."
)

print(
    "- These findings are from a controlled lab dataset and "
    "do not represent a real compromise."
)

import json
from datetime import datetime

log_file = "../honeypot/var/log/cowrie/cowrie.json"
report_file = "../reports/security_report.txt"

connections = set()
usernames = set()
commands = []
login_attempts = 0
successful_logins = 0

with open(log_file, "r") as file:
    for line in file:
        try:
            event = json.loads(line)
            event_id = event.get("eventid")

            if event_id == "cowrie.session.connect":
                connections.add(event.get("src_ip"))

            elif event_id in ["cowrie.login.success", "cowrie.login.failed"]:
                login_attempts += 1
                usernames.add(event.get("username", "Unknown"))

                if event_id == "cowrie.login.success":
                    successful_logins += 1

            elif event_id == "cowrie.command.input":
                commands.append(event.get("input", ""))

        except json.JSONDecodeError:
            continue

report = f"""
===== HONEYPOT SECURITY REPORT =====

Report Date: {datetime.now()}

Source IP addresses: {connections}
Login attempts: {login_attempts}
Successful logins: {successful_logins}
Usernames detected: {usernames}

Commands recorded:
"""

for command in commands:
    report += "- " + command + "\n"

report += "\n===== REPORT COMPLETE ====="

print(report)

with open(report_file, "w") as file:
    file.write(report)

print("\nReport saved successfully!")

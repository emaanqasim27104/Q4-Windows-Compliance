# Windows compliance audit

Run **Q4 Windows compliance** from Actions to dispatch maintenance to four disposable Windows workers. A fifth job assembles the four audit records into Q4-Audit.json.

| Slot | Assigned classroom address |
| --- | --- |
| 1 | 192.168.88.10 |
| 2 | 192.168.88.11 |
| 3 | 192.168.88.12 |
| 4 | 192.168.88.13 |

The assigned addresses are labels on hosted runs. Each worker records its observed private IPv4 addresses and checks its own TCP listeners on 80, 3389, 22 and 8291, Remote Desktop settings, inbound firewall rules and Windows build. Local listeners do not establish remote reachability.

The workflow analyzes C: and requests media-appropriate optimization. Review the verbose output and native exit codes in each endpoint artifact. Only run maintenance on authorized test systems. Keep classroom records and personal information out of this repository.

# SOC Lab 01: SSH Authentication Investigation

**Date:** November 29, 2026  
**Environment:** Windows PowerShell, WSL Ubuntu, Linux shell  
**Focus:** SOC Tier 1 triage, SSH authentication analysis, evidence preservation, incident reporting  
**Type:** Simulated, self-directed learning lab

## Objective

My objective was to investigate suspicious SSH authentication activity on a simulated Linux server. I wanted to understand the Linux commands I used, identify unusual login patterns, and document my findings as a Tier 1 SOC analyst.

I created a sample `auth.log` containing 14 SSH authentication events. I used Linux commands to review the file, filter authentication events, extract IP addresses, and count repeated activity. I then documented the evidence and recommended how I would investigate and respond.

## Tools and commands

- **WSL Ubuntu:** Linux environment on my Windows laptop
- **`pwd`, `mkdir -p`, `cd`:** Navigate and organize the lab directory
- **`ls -lh`, `cat`, `wc -l`:** Inspect files and count log entries
- **`grep`, `grep -c`, `grep -n`:** Find failed and accepted logins
- **`awk`, `sort`, `uniq -c`:** Extract and count source IP addresses
- **`cp`, `sha256sum`:** Copy evidence and compare file hashes

See [Command Notes](commands.md) for syntax and explanations.

## Investigation overview

I identified **9 failed** and **5 successful** SSH authentications.

Two IP addresses stood out:

| Simulated source IP | Observation | Interpretation |
| --- | --- | --- |
| `203.0.113.45` | Six failed attempts against six usernames | Suspicious activity consistent with account enumeration or possible password spraying |
| `198.51.100.77` | Three failed attempts against `analyst`, then one accepted password authentication | Higher investigation priority due to possible credential compromise |

The successful login does **not** prove the account was compromised. Further evidence is needed to verify whether the authentication was authorized and what happened afterward.

My **preliminary severity** was **High**, based on the concerning login sequence and unknown account activity. This is a practice judgment, not an official organizational classification.

Read my [Incident Report](incident-report.md) for the complete timeline, evidence, assumptions, and recommendations.

## Files

- [`auth.log`](auth.log): Simulated SSH authentication records used for the lab
- [`incident-report.md`](incident-report.md): My investigation report, cleaned up for accuracy while preserving my analysis
- [`commands.md`](commands.md): Linux commands, meanings, and examples

## What I learned

This lab helped me understand that a large number of events does not automatically mean an IP is the most dangerous. I have to examine usernames, timestamps, authentication outcomes, and activity after access is granted or denied. I also learned to separate what the logs confirm from what I suspect.

## Next steps

- Correlate SSH authentication with commands, process activity, and other system logs
- Investigate account changes and indicators of lateral movement
- Practice equivalent detections in a SIEM such as Splunk
- Expand the incident report with additional evidence

> **Safety and scope:** All log entries and public IP addresses in this project are simulated. `203.0.113.0/24` and `198.51.100.0/24` are reserved documentation networks. No real systems or accounts were accessed.

# SOC Incident Report 001: Suspicious SSH Authentication Activity

**Date of simulated events:** November 29, 2026  
**Host:** `ubuntu-server`  
**Incident classification:** Suspicious SSH authentication activity  
**Preliminary severity:** **High**  
**Status:** Investigation recommended. Compromise not confirmed.  
**Evidence source:** Simulated `auth.log`, 14 entries

## Executive summary

While reviewing SSH authentication logs, I identified suspicious activity from two source IP addresses. `198.51.100.77` attempted to log in to the `analyst` account three times and failed. On the fourth attempt, the log showed a successful password authentication. I would prioritize this event for investigation because an accepted login after repeated failures raises concern about possible credential compromise.

I also identified `203.0.113.45` attempting six SSH logins using six different usernames. Each attempt failed. This pattern appears consistent with account enumeration or possible password spraying, but the authentication logs alone do not prove which technique was used.

## Key evidence

| Source IP | Time (Nov 29) | Account | Result |
| --- | --- | --- | --- |
| `203.0.113.45` | 08:10:04 | root (invalid user) | Failed |
| `203.0.113.45` | 08:10:09 | admin2 (invalid user) | Failed |
| `203.0.113.45` | 08:10:14 | test (invalid user) | Failed |
| `203.0.113.45` | 08:10:19 | oracle (invalid user) | Failed |
| `203.0.113.45` | 08:10:24 | guest (invalid user) | Failed |
| `198.51.100.77` | 08:12:30 | analyst | Failed |
| `198.51.100.77` | 08:12:37 | analyst | Failed |
| `198.51.100.77` | 08:12:44 | analyst | Failed |
| `198.51.100.77` | 08:12:51 | analyst | **Accepted password** |
| `203.0.113.45` | 08:20:15 | backup | Failed |

Across the full log, there were **9 failed** and **5 accepted** authentications. The five accepted logins include other internal-address events in addition to the suspicious accepted login.

### Observed versus suspected

**Confirmed by the simulated log:**
- `198.51.100.77` successfully authenticated as `analyst` after three failed attempts.
- `203.0.113.45` made six unsuccessful attempts using different usernames.
- The source `203.0.113.45` had the highest number of events, but did not have a successful login in this dataset.

**Not established by this log:**
- Whether the `analyst` login was unauthorized or the credentials were stolen
- Whether either source was controlled by a malicious actor
- Whether the account had excessive privileges
- Whether any lateral movement, malware execution, or data exfiltration occurred

## Severity justification

I classified the alert as **High** for initial triage. The main concern is the successful SSH login to the `analyst` account immediately after repeated failures from the same source. If the authentication was unauthorized, an attacker might gain access to the system and attempt further actions.

I would not classify this as Critical from the authentication log alone. There is no confirmed lateral movement, data theft, malware activity, or operational disruption. Severity should be adjusted based on additional evidence and the organization's incident response policy.

## Recommended investigation and response

1. **Validate the login.** Check whether the `analyst` user recognizes the session, source address, and time. Review access records and related authentication events.
2. **Escalate to the appropriate SOC or incident response team.** Provide the IP addresses, accounts, timestamps, and why the successful login deserves priority.
3. **Investigate post-login activity.** Review process execution, shell history where available and reliable, privilege escalation, new accounts, and connections to other hosts.
4. **Contain if unauthorized access is suspected or confirmed.** Follow organizational procedures to revoke sessions, disable or secure the affected account, and reset credentials as appropriate. Isolate an affected host if evidence and policy warrant it.
5. **Review security controls.** Check access restrictions, least privilege, SSH settings, authentication protections, monitoring, and network segmentation.

## Evidence integrity

I created a working copy of the simulated log using `cp auth.log auth-evidence.log`. I then ran `sha256sum auth.log auth-evidence.log` and observed matching SHA-256 hashes, indicating the two files had identical contents at the time of comparison.

I did not record the hexadecimal hash values in my notes, so this report does not invent them. In a real investigation, I would capture the values, timestamps, evidence source, collection method, and chain-of-custody details.

## Conclusion

This investigation showed me why analysts need to review the full context of authentication events. `203.0.113.45` made the most unsuccessful login attempts, but `198.51.100.77` raised the higher concern because of the accepted login after repeated failures. I would continue investigating that account before concluding whether it was compromised.

*This is a simulated educational report, not a record of an actual security incident.*

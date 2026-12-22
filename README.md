# Cybersecurity notes

I use these notes to connect network traffic and authentication records to investigative decisions. All examples below are educational.

## Lab guide

| Question | Lab | Skills |
|---|---|---|
| How does a browser reach a server? | [Wireshark traffic analysis](labs/2026-12-18-wireshark-traffic-analysis/README.md) | ICMP, DNS, TCP and TLS |
| Which SSH events deserve review? | [SOC Lab 01](labs/2026-11-29-soc-ssh-auth-investigation/README.md) | Linux, evidence handling and incident reporting |
| How does a failed login differ from a failed MFA challenge? | [Splunk exercise](#splunk-exercise) | Filtering, grouping and timeline analysis |

[Ports and protocols reference](networking/ports-and-protocols.md)

## Splunk exercise

This standalone example creates four fictional events in memory. Paste the full search into Search & Reporting.

```spl
| makeresults count=4
| streamstats count AS n
| eval _time=_time-(4-n)*30, username="demo", action=if(n=4,"success","failed")
| eval mfa_result=case(n<=2,"not_attempted",n=3,"failed",n=4,"passed")
| sort 0 + _time
| table _time username action mfa_result
```

Append this line to compare the two fields.

```spl
| stats count by action mfa_result
```

| Overall outcome | MFA result | Expected count |
|---|---|---:|
| failed | not_attempted | 2 |
| failed | failed | 1 |
| success | passed | 1 |

Three logins failed. Only one recorded a failed MFA challenge. Counting every failed login as an MFA failure would triple the count in this sample.

## Investigation checklist

- Keep the event time and time zone visible. Sort before dropping the field used for ordering.
- Compare the source IP and device with earlier activity. Record any limits in the available history.
- Separate observations from hypotheses. Identify the evidence needed to confirm who approved a login.

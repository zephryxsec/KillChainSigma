# KillChainSigma

Seven Sigma rules covering one full attack path through an Active Directory
environment, start to finish: an attacker with an ordinary foothold walks out
the other side with domain admin and a golden ticket in their pocket. Most
Sigma rule packs I've come across online are collections of one-off
detections with no relationship to each other. This one isn't - every rule
here maps to a specific stage of the same chain, and they're meant to be read
and deployed together, not picked at individually.

I wrote these after building a small lab AD environment specifically to run
this chain end to end and see what each stage actually left behind in the
logs, rather than writing detections against technique descriptions alone.
The full walkthrough - what I ran, what fired, what didn't, and why - is over
on my site: **[zephryx.in/writeups/ad-killchain-lab](https://zephryx.in/writeups/ad-killchain-lab/)**.

## The chain

```
Foothold
   │
   ├── Kerberoasting ───────────┐
   │                            ├──► Credential Access
   └── AS-REP Roasting ─────────┘
                │
                ▼
   ┌── Pass-the-Hash ───────────┐
   ├── Remote Service Creation ─┼──► Lateral Movement
   └── WMI Execution ───────────┘
                │
                ▼
   ┌── DCSync ──────────────────┐
   └── Golden Ticket ───────────┴──► Domain Dominance
```

## Rules

| # | Rule | Stage | Technique | Level |
|---|------|-------|-----------|-------|
| 1 | [Kerberoasting](rules/1-credential-access/kerberoasting.yml) | Credential Access | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | high |
| 2 | [AS-REP Roasting](rules/1-credential-access/asrep-roasting.yml) | Credential Access | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | medium |
| 3 | [Pass-the-Hash](rules/2-lateral-movement/pass-the-hash.yml) | Lateral Movement | [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | low |
| 4 | [Remote Service Creation](rules/2-lateral-movement/remote-service-creation.yml) | Lateral Movement | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | high |
| 5 | [WMI Execution](rules/2-lateral-movement/wmi-execution.yml) | Lateral Movement | [T1047](https://attack.mitre.org/techniques/T1047/) | medium |
| 6 | [DCSync](rules/3-domain-dominance/dcsync.yml) | Domain Dominance | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | critical |
| 7 | [Golden Ticket](rules/3-domain-dominance/golden-ticket.yml) | Domain Dominance | [T1558.001](https://attack.mitre.org/techniques/T1558/001/) | high |

Rule 6 (DCSync) is the one I'd actually trust enough to page on, once you
have replaced the placeholder `DC01$` and `DC02$` in it with your own domain
controllers. Until you do, it fires on them. Rule 7 (Golden Ticket) has not
been tested against a real forged ticket, and may not see one at all: its
description says why. A couple of the others - Pass-the-Hash especially - are
honest about being blunt instruments that need baselining against your own
environment before they're worth anything above a `low` severity. I'd rather ship a rule that
admits its own limitations in the description than one that oversells
itself and gets muted after a week of false positives.

## What has been tested

Every rule was replayed on the public recordings in
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
(278 files, 37,364 events).

| Rule | Result |
|------|--------|
| DCSync | Fires on all 3 events in `CA_DCSync_4662.evtx` |
| WMI Execution | Fires on all 3 commands in `LM_wmiexec_impacket_sysmon_whoami.evtx` |
| Remote Service Creation | The command-line check fires on `System_7045_namedpipe_privesc.evtx`, made by a different tool. Misses the 3 services with made-up names in `LM_Remote_Service02_7045.evtx`. No recording of PsExec's own 7045 was available |
| Pass-the-Hash | Noisy: 16 alerts from 9 recordings, only one of them labelled pass-the-hash |
| Kerberoasting, AS-REP Roasting, Golden Ticket | Not tested. The collection has no recording of them |

These recordings are nearly all attacks, so they say nothing about how many
false alarms a rule makes on a normal day.

## Using these

Every rule is written in standard [Sigma](https://github.com/SigmaHQ/sigma)
format and should convert cleanly with `sigma-cli` / `pySigma` to whatever
your SIEM actually speaks:

```bash
pip install sigma-cli
sigma plugin install splunk
sigma convert -t splunk -p splunk_windows ./rules/1-credential-access/kerberoasting.yml
```

A few of these need specific audit policy turned on before they'll ever fire
- each rule's `logsource.definition` field says exactly what. If you deploy
rule 1 and 2 (Kerberoasting, AS-REP roasting) without "Audit Kerberos Service
Ticket Operations" and "Audit Kerberos Authentication Service" enabled on
your DCs, you will get silence and mistake it for security.

## What's not here

This pack stops at DCSync and Golden Ticket because that's where the lab
writeup stops. It doesn't cover the initial foothold (that's target-specific
and covered separately in my other writeups), Kerberos delegation abuse, or
ADCS/certificate-based escalation paths - those are different chains and
probably a second pack later.

## License

MIT - see [LICENSE](LICENSE). Use these, fork these, tell me when one of them
is wrong.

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
| 1 | [Kerberoasting](rules/1-credential-access/kerberoasting.yml) | Credential Access | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | medium, high for five or more services |
| 2 | [AS-REP Roasting](rules/1-credential-access/asrep-roasting.yml) | Credential Access | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | medium |
| 3 | [Pass-the-Hash](rules/2-lateral-movement/pass-the-hash.yml) | Lateral Movement | [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | low |
| 4 | [Remote Service Creation](rules/2-lateral-movement/remote-service-creation.yml) | Lateral Movement | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | high |
| 5 | [WMI Execution](rules/2-lateral-movement/wmi-execution.yml) | Lateral Movement | [T1047](https://attack.mitre.org/techniques/T1047/) | medium |
| 6 | [DCSync](rules/3-domain-dominance/dcsync.yml) | Domain Dominance | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | critical |
| 7 | [Golden Ticket](rules/3-domain-dominance/golden-ticket.yml) | Domain Dominance | [T1558.001](https://attack.mitre.org/techniques/T1558/001/) | high |

Rule 6 (DCSync) is the one I'd actually trust enough to page on, once you
have replaced the placeholder `DC01$` and `DC02$` in it with your own domain
controllers. Until you do, it fires on them. Rule 7 (Golden Ticket) catches a
common Mimikatz slip, not golden tickets in general: Rubeus and Impacket do not
make that mistake, so silence from it proves nothing. Rule 1 (Kerberoasting)
needs your own list of services that still use RC4 before you turn it on. A
couple of the others - Pass-the-Hash especially - are honest about being blunt
instruments that need baselining against your own environment before they're
worth anything above a `low` severity. I'd rather ship a rule that admits its
own limitations in the description than one that oversells itself and gets
muted after a week of false positives.

## What has been tested

Every rule was replayed on two public sets of attack recordings,
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) and
[EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)
(571 files, 50,176 events).

| Rule | Result |
|------|--------|
| DCSync | Fires on all 3 events of the attack in `CA_DCSync_4662.evtx` and all 3 in `ID4662-DCsync attack using Mimikatz.evtx` |
| Remote Service Creation | Fires on PsExec (`ID7045-7036 PSexec service installation.evtx`), on SMBexec (`ID7045-4697-SMBexec service registration.evtx`) and on `System_7045_namedpipe_privesc.evtx`. Misses other made-up service names, such as the 3 in `LM_Remote_Service02_7045.evtx` and all 244 in the Tchopper recording |
| Remote Service Creation, Impacket check | **Not tested on a real recording: none was found.** Matches 500 of 500 events made with the naming code from Impacket 0.13.1. Only covers the default settings: `-service-name` or `-remote-binary-name` gets past it |
| WMI Execution | Fires on `LM_wmiexec_impacket_sysmon_whoami.evtx` and 4 files in the second set. Needs the parent process name, so it misses the wmiexec in `ID4688-5145-WMIexec execution via SMB.evtx`, where 4688 does not record it |
| AS-REP Roasting | Fires on `ID4768-Kerberos AS-REP Roasting.evtx` |
| Pass-the-Hash | Noisy: 76 alerts from 21 recordings, only one of them labelled pass-the-hash |
| Kerberoasting | Fires on both recorded attacks: the single ticket in `ID4769-Kerberoast ticket with low encryption.evtx`, and all 5 in `purplesharp_ad_playbook_I.zip`, which also reaches the limit for the high alert. Misses an attacker who asks for AES tickets |
| Golden Ticket | Fires on all 8 forged-ticket requests in `ID4769-Golden ticket issued.evtx`, because their domain name is in small letters. Only one recording was found. Reading the source code shows that Rubeus and Impacket's `ticketer.py` write it in capitals, so tickets made with them get past it. The RC4 check has never matched a recording |

The Kerberoasting and Golden Ticket rules were also run on a third set, the 127
Windows host recordings in
[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (commit
`d9d40ef`). `purplesharp_ad_playbook_I.zip` comes from there. The other rules have
not been run on it. The rules were replayed as SQLite searches, not inside Splunk,
and the five-service count was checked separately, against the event times.

For false alarms, the Remote Service Creation rule was also run on 203 service
installs from 7 normal Windows computers
([evtx-baseline](https://github.com/NextronSystems/evtx-baseline) v0.8.2). It
raised none. Those are quiet machines, not a busy company network. They hold too
few remote logins and no Kerberos or directory events, so they say nothing about
false alarms from the other rules.

For Golden Ticket, the three attack sets hold 172 other service tickets, from 5
domains. All of them have the domain in capitals and none set the rule off. That is
a small lab sample. For Kerberoasting, the only RC4 tickets found for user-run
services were the attacks themselves, so false alarms on a network that still uses
RC4 have not been measured.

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

# Responding to a Nation-State Cyber Attack

An SSH login succeeded three seconds after a failed attempt from the same address. Thirteen seconds later, the session gained root access. By the time 31 seconds had elapsed since login, a new account existed. This case study follows that sequence from the authentication log through containment and service validation.

**Context** · Udacity Security Engineer Nanodegree · Simulated Linux incident · Analyst: Hussain

## Executive summary

The South Udan jump host connected an administrative network to a simulated processing plant. An accepted SSH password gave an intruder access to the host. Within half a minute, the authentication log recorded a root session and a newly created account. That sequence established a loss of trust in the jump host. The available logs did not establish disruption to the plant.

The response focused on three questions. Which files warranted investigation? Which access paths remained open? Could the web service still respond after its privileges changed? A custom detection rule surfaced a file the antivirus pass had cleared. Account and listener checks documented containment, and an HTTP request verified service availability after Apache restarted under its dedicated worker identity.

The remaining recovery decision concerns a second account with UID 0. Its authorization and the integrity of the host need verification before the system returns to trusted service.

## Investigation at a glance

| Question | Finding | Evidence |
| --- | --- | --- |
| How did the intrusion progress? | The archived SSH, sudo and account-management events connect one login to root access and account creation. | [Event log](mitigation/events.txt) |
| What did signature scanning miss? | ClamAV flagged three files. A targeted YARA check identified a fourth file, SSH-One. | [ClamAV report](detection/clamAV_report.txt) · [YARA test](detection/YARA-review.txt) |
| What changed during containment? | The account check returned “darklord absent.” The captured listener list shows SSH on port 22. | [Containment checks](mitigation/containment.txt) |
| Did Apache still serve requests after hardening? | The service returned HTTP 200. Worker processes ran as apache-user, and the Server header omitted the version. | [Runtime validation](hardening/apache-validation.txt) |

## 1. Detection

The antivirus scan covered eight files in the Downloads directory. Its signature database was over seven days old. The scan identified ft32, ft64 and wipefs, while SSH-One received an OK verdict. A second pass used a [custom YARA rule](detection/callout-review.yar) matching the embedded string `darkl0rd.com`. SSH-One was the only match among the eight files. That match identifies an indicator in the file. Establishing an outbound connection would require network evidence.

## 2. Incident timeline and containment

The archived entries below are dated 22 September 2020. The [event file](mitigation/events.txt) also includes a later lab authentication event from a different address.

| Host log time | Observed event |
| --- | --- |
| 10:53:54 | SSH rejected a password for ubuntu from 192.168.56.1. |
| 10:53:57 | SSH accepted a password for the same account, source address and source port. |
| 10:54:10 | sudo and su recorded a root session. |
| 10:54:28 | The system created the darklord group and user. |

Investigation associated the remotesec process with TCP port 56565. Follow-up checks recorded removal of darklord and an effective SSH policy of `permitrootlogin no`. The [proposed firewall rule](mitigation/proposed-rule.txt) documents an additional restriction on SSH from the observed source. Its deployment was not verified.

### Evidence from the lab

![OSSEC web console showing recent host events](images/OSSEC-live.png)

![Terminal showing the effective SSH root-login policy and listening sockets](images/SSH-final.png)

## 3. Hardening and service validation

Apache reported version 2.4.7 on Ubuntu. The team configured a dedicated worker account and group, then checked process ownership after restart. The parent process remained root and three workers ran as apache-user under apache-group. The document root belonged to that account. The configuration directory and executable remained root-owned.

The [configuration record](hardening/apache_version_patching.txt) documents the version-disclosure settings. The [HTTP response and process listing](hardening/apache-validation.txt) show the resulting service behavior. Suppressing version disclosure leaves software patching as a separate maintenance task.

## Outcome and remaining questions

The lab produced a tested file indicator, a timeline of privilege escalation, containment checks and a working web service under a dedicated worker identity. One material issue remained open: the archived account listing included a separate UID 0 identity, voldemort. Its origin and authorization require investigation before restoring trust in the host.

The evidence covers the jump host. Impact on plant operations and attribution to a specific actor remain unverified. The historical OpenVAS screenshot and the queued scan of the current VM do not establish a completed vulnerability assessment of that VM.


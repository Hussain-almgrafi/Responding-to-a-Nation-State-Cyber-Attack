# Responding to a Nation-State Cyber Attack

**Hussain AlMagrafi** · Udacity Security Engineer Nanodegree · Linux incident response lab

## Executive summary

At 10:53:57, the South Udan jump host accepted an SSH password. At 10:54:28, someone created the account `darklord`. I traced the 31 seconds between those events through the authentication log. A root session opened 13 seconds after login, placing privileged access before the account creation.

ClamAV flagged three of the eight files I examined. One more file, `SSH-One`, contained a domain worth investigating. I wrote a YARA rule for that string and tested it against the same eight files. Only `SSH-One` matched.

After containment, I checked the account list, listening sockets and effective SSH policy. I also verified that Apache served an HTTP request after its workers switched to a dedicated identity. One finding still affected the recovery decision: a second account, `voldemort`, had UID 0. I would keep the host isolated pending an explanation for that account and a trusted rebuild.

[Browse all lab screenshots](images)

## Investigation at a glance

| Question | Finding | Evidence |
| --- | --- | --- |
| How did the intrusion progress? | The archived SSH, sudo and account-management events connect one login to root access and account creation. | [Event log](mitigation/events.txt) |
| What did signature scanning miss? | ClamAV flagged three files. A targeted YARA check identified a fourth file, SSH-One. | [ClamAV report](detection/clamAV_report.txt) · [YARA test](detection/YARA-review.txt) |
| What changed during containment? | The account check returned “darklord absent.” The captured listener list shows SSH on port 22. | [Containment checks](mitigation/containment.txt) |
| Did Apache still serve requests after hardening? | The service returned HTTP 200. Worker processes ran as apache-user, and the Server header omitted the version. | [Runtime validation](hardening/apache-validation.txt) |

## 1. Detection

The antivirus scan covered eight files in the Downloads directory. Its signature database was over seven days old. The scan identified ft32, ft64 and wipefs, while SSH-One received an OK verdict. A second pass used a [custom YARA rule](detection/callout-review.yar) matching the embedded string `darkl0rd.com`. SSH-One was the only match among the eight files. That match identifies an indicator in the file. Establishing an outbound connection would require network evidence.

<details>
<summary>Lab startup and login screenshots</summary>

![VM startup](images/startup.png)
![Guest boot screen](images/boot.png)
![Guest display](images/guest.png)
![Lab login screen](images/login.png)

</details>

## 2. Incident timeline and containment

The archived entries below are dated 22 September 2020. The [event file](mitigation/events.txt) also includes a later lab authentication event from a different address.

| Host log time | Observed event |
| --- | --- |
| 10:53:54 | SSH rejected a password for ubuntu from 192.168.56.1. |
| 10:53:57 | SSH accepted a password for the same account, source address and source port. |
| 10:54:10 | sudo and su recorded a root session. |
| 10:54:28 | The system created the darklord group and user. |

Investigation associated the remotesec process with TCP port 56565. Follow-up checks recorded removal of darklord and an effective SSH policy of `permitrootlogin no`. The [proposed firewall rule](mitigation/proposed-rule.txt) documents an additional restriction on SSH from the observed source. Its deployment was not verified.

### Authentication and host monitoring

![Authentication capture](images/Authentication.png)

<details>
<summary>Additional authentication, OSSEC and SSH captures</summary>

![Authentication screen](images/auth.png)
![OSSEC console](images/OSSEC.png)
![SSH policy capture](images/SSH-policy.png)

</details>

![OSSEC web console showing recent host events](images/OSSEC-live.png)

![Terminal showing the effective SSH root-login policy and listening sockets](images/SSH-final.png)

## 3. Hardening and service validation

Apache reported version 2.4.7 on Ubuntu. I configured a dedicated worker account and group, then checked process ownership after restart. The parent process remained root and three workers ran as apache-user under apache-group. The document root belonged to that account. The configuration directory and executable remained root-owned.

The [configuration record](hardening/apache_version_patching.txt) documents the version-disclosure settings. The [HTTP response and process listing](hardening/apache-validation.txt) show the resulting service behavior. Suppressing version disclosure leaves software patching as a separate maintenance task.

### Vulnerability scan

The archived Greenbone results for 192.168.56.101 are dated 25 August 2022. The highest-rated row flags an outdated scan engine. The rows below it list SSH algorithm findings. The later task for 192.168.56.102 was last observed in the queue.

![Greenbone results dated 25 August 2022](images/OpenVAS-2022-08-25.png)

## Outcome and remaining questions

The lab produced a tested file indicator, a timeline of privilege escalation, containment checks and a working web service under a dedicated worker identity. One material issue remained open: the archived account listing included a separate UID 0 identity, voldemort. Its origin and authorization require investigation before restoring trust in the host.

The evidence covers the jump host. Impact on plant operations and attribution to a specific actor remain unverified. The historical OpenVAS screenshot and the queued scan of the current VM do not establish a completed vulnerability assessment of that VM.

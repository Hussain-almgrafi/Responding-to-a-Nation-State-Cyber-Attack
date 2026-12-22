# Responding to a Nation-State Cyber Attack

**Hussain AlMagrafi** · Udacity Security Engineer Nanodegree · Systems Security project

## Executive summary

South Udan relies on a jump host for access to its Tridanium processing plant. When the host accepted a suspicious SSH login, I followed the account through the authentication log. Within 31 seconds the intruder had opened a root session and created a new account. The evidence placed the compromise on the jump host. Its effect on the plant remained unknown.

I tested a YARA rule against eight files and found a domain in `SSH-One` that the initial antivirus scan had missed. After containment I checked that the unauthorized account was gone and that SSH denied direct root login. Apache still served requests after its workers moved to a dedicated account.

A second account held root privileges. I recommended keeping the host isolated until its owner could be identified and the system rebuilt from a trusted image.

## Cybersecurity skills demonstrated

[Udacity’s Systems Security project](https://www.udacity.com/course/system-security--cd0631) covers threat detection, mitigation and system hardening. The evidence below shows how I applied those skills.

| Skill | Work sample |
| --- | --- |
| Host-based intrusion detection | [Correlated OSSEC alerts with SSH and sudo records to reconstruct the login sequence](mitigation/events.txt) |
| File analysis and detection engineering | [Tested a custom YARA rule and checked which files matched](detection/YARA-review.txt) |
| Access control and containment | [Verified account removal and reviewed SSH policy and listening ports](mitigation/containment.txt) |
| Service hardening | [Checked Apache worker privileges and verified the HTTP response after restart](hardening/apache-validation.txt) |
| Vulnerability assessment | [Interpreted historical OpenVAS findings and identified which host the report covered](images/OpenVAS-2022-08-25.png) |

[Browse the evidence screenshots](images)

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


# Responding to a Nation-State Cyber Attack

This is the second project in Udacity’s Security Engineer Nanodegree. In this lab I investigated a compromised Linux server used to access South Udan’s Tridanium plant. My task was to detect the threat, contain unauthorized access and harden the server.

**Latest dated file analysis** · 19 December 2026

## Executive summary

Within 31 seconds of logging in the intruder had opened a root session and created a new account.

ClamAV flagged three files. A YARA rule I wrote picked up a fourth file that contained a suspicious domain. I then verified that the unauthorized account was gone and direct root login was disabled. After moving Apache workers to a dedicated account I checked that the server still answered an HTTP request.

One account with root privileges remained unexplained. My recommendation was to keep the server isolated pending a trusted rebuild.

## 1. Threat detection

<details>
<summary>Lab startup and login screenshots</summary>

![VM startup](01-detection/startup.png)
![Guest boot screen](01-detection/boot.png)
![Guest display](01-detection/guest.png)
![Lab login screen](01-detection/login.png)

</details>

### 1.1 Scan the Downloads directory

I ran ClamAV recursively on `/home/ubuntu/Downloads/` and saved the output in `clamAV_report.txt`.

```sh
clamscan -r /home/ubuntu/Downloads/
```

```text
/home/ubuntu/Downloads/moni.lod: OK
/home/ubuntu/Downloads/notes.txt: OK
/home/ubuntu/Downloads/SSH-One: OK
/home/ubuntu/Downloads/gates.lod: OK
/home/ubuntu/Downloads/ft32: Unix.Malware.Agent-6774375-0 FOUND
/home/ubuntu/Downloads/ft64: Unix.Malware.Agent-6774336-0 FOUND
/home/ubuntu/Downloads/wipefs: Unix.Tool.Miner-6443173-0 FOUND
/home/ubuntu/Downloads/tmplog: OK

----------- SCAN SUMMARY -----------
Known viruses: 8874078
Engine version: 0.100.3
Scanned directories: 1
Scanned files: 8
Infected files: 3
Data scanned: 2.42 MB
Data read: 2.40 MB (ratio 1.01:1)
Time: 1373.786 sec (22 m 53 s)
```

ClamAV also warned that its signature database was over seven days old.

### 1.2 Identify the suspicious file

The first scan marked `SSH-One` as OK. Static inspection found the string `darkl0rd.com` inside it. I recorded that finding in `suspicious-file.txt`. The string gave me something to test without running the executable.

### 1.3 Write and test a YARA rule

I saved this rule in `callout-review.yar` and checked it against the same eight files.

```yara
rule SouthUdan_Callout {
    meta:
        author = "Hussain"
        description = "Detects the domain embedded in SSH-One"
        source = "Udacity lab - static file analysis"
    strings:
        $domain = "darkl0rd.com" ascii nocase
    condition:
        $domain
}
```

The second pass recorded one match in `YARA-review.txt`.

```text
/home/ubuntu/Downloads/SSH-One: YARA.SouthUdan_Callout.UNOFFICIAL FOUND
```

## 2. Threat mitigation

### 2.1 Review authentication events

The archived SSH and account records show how quickly the intruder gained privileges. Times below follow the original host log.

| Host log time | Observed event |
| --- | --- |
| 10:53:54 | SSH rejected a password for ubuntu from 192.168.56.1. |
| 10:53:57 | SSH accepted a password for the same account, source address and source port. |
| 10:54:10 | sudo and su recorded a root session. |
| 10:54:28 | The system created the darklord group and user. |

![Authentication capture](02-mitigation/Authentication.png)

### 2.2 Contain unauthorized access

Investigation associated the remotesec process with TCP port 56565. Follow-up checks recorded removal of darklord and an effective SSH policy of `permitrootlogin no`. The proposed firewall rule documents an additional restriction on SSH from the observed source. Its deployment was not verified.

### 2.3 Verify host monitoring and SSH policy

<details>
<summary>Additional authentication, OSSEC and SSH captures</summary>

![Authentication screen](02-mitigation/auth.png)
![OSSEC console](02-mitigation/OSSEC.png)
![SSH policy capture](02-mitigation/SSH-policy.png)

</details>

![OSSEC web console showing recent host events](02-mitigation/OSSEC-live.png)

![Terminal showing the effective SSH root-login policy and listening sockets](02-mitigation/SSH-final.png)

## 3. System hardening

### Verify Apache privileges and service availability

Apache reported version 2.4.7 on Ubuntu. I configured a dedicated worker account and group, then checked process ownership after restart. The parent process remained root and three workers ran as apache-user under apache-group. The document root belonged to that account. The configuration directory and executable remained root-owned.

The configuration and response excerpts show what changed after restart.

```apache
ServerTokens Prod
ServerSignature Off
```

```text
HTTP/1.1 200 OK
Server: Apache
```
 Suppressing version disclosure leaves software patching as a separate maintenance task.

### Vulnerability scan

The archived Greenbone results for 192.168.56.101 are dated 25 August 2022. The highest-rated row flags an outdated scan engine. The rows below it list SSH algorithm findings. The later task for 192.168.56.102 was last observed in the queue.

![Greenbone results dated 25 August 2022](03-hardening/OpenVAS-2022-08-25.png)

## Outcome and remaining questions

The lab produced a tested file indicator, a timeline of privilege escalation, containment checks and a working web service under a dedicated worker identity. One material issue remained open: the archived account listing included a separate UID 0 identity, voldemort. Its origin and authorization require investigation before restoring trust in the host.

The evidence covers the jump host. Impact on plant operations and attribution to a specific actor remain unverified. The historical OpenVAS screenshot and the queued scan of the current VM do not establish a completed vulnerability assessment of that VM.

## Skills summary

**Applied in this project** · ClamAV scanning · YARA rule testing · SSH log analysis · Host monitoring with OSSEC · Apache hardening

**Systems Security topics**

| Area | Skills |
| --- | --- |
| Access | Access management · Mandatory access control · Data security fundamentals · Data encryption |
| Hardening | Server hardening strategy · Operating system hardening · Unix os hardening · Chroot jails |
| Detection | Threat hunting · Advanced persistent threat · Yara rules · Osquery · File integrity monitoring · Host-based idss |
| Defense | Firewalls · Intrusion detection systems · Intrusion prevention |
| Vulnerabilities | Vulnerability assessment · Vulnerability scanning · Cve · Cybersecurity advisories · Vulnerability exploitation · Vulnerability patching |
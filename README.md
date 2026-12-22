# Responding to a Nation-State Cyber Attack

This is the second project in Udacity’s Security Engineer Nanodegree. In this simulation I investigated a compromised Linux server that provided access to South Udan’s Tridanium processing plant.

## Executive summary

An alert about failed SSH logins raised a more urgent question. Had anyone gained access? I found a successful login three seconds after a failed attempt on the same connection. The account opened a root session 13 seconds later. By the 31-second mark the intruder had created a new user named `darklord`.

I reviewed eight files from the server. ClamAV flagged three of them but marked `SSH-One` as clean. A suspicious domain embedded in that file gave me a way to check the entire directory. I wrote a YARA rule and tested it against all eight files. Only `SSH-One` matched.

After removing `darklord` I verified that SSH blocked direct root login. I also moved Apache workers to a dedicated account and confirmed that the web server still answered requests. The records established a compromise of the access server. The impact on plant operations remains unknown.

---

## 1. Threat detection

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

---

### 1.2 Identify the suspicious file

The first scan marked `SSH-One` as OK. Static inspection found the string `darkl0rd.com` inside it. I recorded that finding in `suspicious-file.txt`. The string gave me something to test without running the executable.

---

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

---

### 1.4 Review the YARA match

**YARA test results · 19 December 2026**

```text
/home/ubuntu/Downloads/moni.lod: OK
/home/ubuntu/Downloads/notes.txt: OK
/home/ubuntu/Downloads/SSH-One: YARA.SouthUdan_Callout.UNOFFICIAL FOUND
/home/ubuntu/Downloads/gates.lod: OK
/home/ubuntu/Downloads/ft32: OK
/home/ubuntu/Downloads/ft64: OK
/home/ubuntu/Downloads/wipefs: OK
/home/ubuntu/Downloads/tmplog: OK

----------- SCAN SUMMARY -----------
Known viruses: 1
Engine version: 0.100.3
Scanned directories: 1
Scanned files: 8
Infected files: 1
```

The match confirms that the string appears in the file. Verifying contact with the domain would require network logs.

---

## 2. Threat mitigation

---

### 2.1 Check SSH activity in OSSEC

I verified that OSSEC recorded a successful SSH login during the lab. Rule 5715 identified the account as `ubuntu`. I used the archived log for the intrusion timeline.

**OSSEC dashboard** — The latest events panel shows recent activity on the monitored host.

![OSSEC dashboard and latest events](02-mitigation/OSSEC-live.png)

**Login verification** — I compared the test login with the authentication log. The lab event came from `192.168.56.102`. The archived connection examined below came from a different address.

![Successful lab login in the Ubuntu authentication log](02-mitigation/Authentication.png)

---

### 2.2 Trace the source address

The failed and successful attempts shared the same SSH process ID and source port. That tied the two entries to the same connection.

```text
sshd[2843]: Failed password for ubuntu from 192.168.56.1 port 58331 ssh2
sshd[2843]: Accepted password for ubuntu from 192.168.56.1 port 58331 ssh2
```

| Host log time | Observed event |
| --- | --- |
| 10:53:54 | SSH rejected a password for ubuntu from 192.168.56.1. |
| 10:53:57 | SSH accepted a password for the same account, source address and source port. |
| 10:54:10 | sudo and su recorded a root session. |
| 10:54:28 | The system created the darklord group and user. |

**Archived privilege changes** · `events.txt`

```text
Sep 22 10:54:10 ubuntu-VirtualBox sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/bin/su
Sep 22 10:54:28 ubuntu-VirtualBox useradd[2971]: new user: name=darklord, UID=1001, GID=1001, home=/home/darklord, shell=/bin/bash
```

---

### 2.3 Review the proposed firewall rule

The proposed rule restricts incoming SSH traffic from the address in the archived log. Its deployment remains unverified.

```sh
iptables -I INPUT 1 -s 192.168.56.1/32 -p tcp --dport 22 -j DROP
```

---

### 2.4 Identify the account and listener

| Finding | Value |
| --- | --- |
| Account | `darklord` |
| User ID | `1001` |
| Process | `remotesec` |
| Listening port | `56565/tcp` |

**Account checks** · `containment.txt`

```text
uid=1001(darklord) gid=1001(darklord) groups=1001(darklord)
darklord absent
```

The account check returned `darklord absent` after removal. The captured listener list showed SSH on port 22. I also found a second account named `voldemort` with UID 0.

---

### 2.5 Verify direct root login is disabled

The effective SSH policy matters because configuration files can contain multiple settings. These checks display the active policy and listening sockets.

```sh
sudo sshd -T | grep '^permitrootlogin'
sudo ss -lntp
```

![Ubuntu terminal showing the SSH policy and listening sockets](02-mitigation/auth.png)

The final check shows `PermitRootLogin no` in the configuration and `permitrootlogin no` in the effective policy. The two listener rows show SSH on port 22 for IPv4 and IPv6.

![Terminal showing the effective SSH root-login policy and listening sockets](02-mitigation/SSH-final.png)

---

## 3. System hardening

---

### 3.1 Review the archived OpenVAS report

The archived Greenbone results for 192.168.56.101 are dated 25 August 2022. The highest-rated row flags an outdated scan engine. The rows below it list SSH algorithm findings. The later task for 192.168.56.102 was last observed in the queue.

![Greenbone results dated 25 August 2022](03-hardening/OpenVAS-2022-08-25.png)

---

### 3.2 Check the Apache version and public header

```sh
apache2ctl -v
```

```text
Server version: Apache/2.4.7 (Ubuntu)
```

I set the following directives in `/etc/apache2/conf-available/security.conf` to limit the version information exposed to clients.

```apache
ServerTokens Prod
ServerSignature Off
```

---

### 3.3 Run Apache workers under a dedicated account

I assigned the document root to `apache-user` and `apache-group`. The Apache executable and configuration directory stayed under root ownership.

**Recorded ownership and permissions** · `apache-validation.txt`

```text
apache-user apache-group 755 /var/www/html
root root 755 /etc/apache2
root root 755 /usr/sbin/apache2
```

**Worker identity in `/etc/apache2/envvars`**

```sh
export APACHE_RUN_USER=apache-user
export APACHE_RUN_GROUP=apache-group
```

**Directives in `/etc/apache2/apache2.conf`**

```apache
User ${APACHE_RUN_USER}
Group ${APACHE_RUN_GROUP}
```

---

### 3.4 Verify the running service

These checks show which account runs each process and what a client receives.

```sh
ps -C apache2 -o uid,user,group,cmd
curl -I http://localhost/
```

```text
UID  USER         GROUP         CMD
  0  root         root          /usr/sbin/apache2 -k start
995  apache-user  apache-group  /usr/sbin/apache2 -k start
995  apache-user  apache-group  /usr/sbin/apache2 -k start
995  apache-user  apache-group  /usr/sbin/apache2 -k start

HTTP/1.1 200 OK
Server: Apache
```

The three workers ran under the dedicated account. Apache returned HTTP 200 and omitted its version from the header. Software patching remains a separate task.

---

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

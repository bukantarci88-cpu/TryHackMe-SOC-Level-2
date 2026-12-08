# L2 - 12.6. The Silent Transfer

### Case Briefing

This challenge assumes you can filter packet captures, work with Zeek logs, and pivot between related network events.  

### The Investigation

A forensic workstation is available for this investigation. It includes Wireshark, TShark, Zui, Zeek command-line tools such as `zeek-cut`(extracts specified columns from Zeek's tab-separated log files.), and standard terminal utilities. All evidence is stored in `/home/ubuntu/capstone/`:

- `snort_alerts.log`: Snort detection output
- `zeek_logs/`: Zeek connection, DNS, TLS, HTTP, file, and notice logs
- `investigation.pcap`: Packet capture for packet-level validation
- `fortigate_traffic.log`: Firewall traffic covering internal and cross-subnet activity
- `references/`: Local threat intelligence and MITRE ATT&CK reference material

SSL (Secure Sockets Layer) and SMB (Server Message Block)

| **Log File** | **Description** | **Key Information Captured** |
| --- | --- | --- |
| **`conn.log`** | Connection logs | Overall summary of all TCP/UDP/ICMP network connections (source/destination IPs, ports, duration, bytes sent/received). |
| **`dns.log`** | DNS activity | All Domain Name System queries and responses (domain names requested, resolved IP addresses, query types). |
| **`files.log`** | File transfers | Metadata for files transferred over network protocols like HTTP, FTP, or SMB (hashes, file size, MIME type). |
| **`http.log`** | HTTP traffic | Details of plain-text web requests and responses (URLs visited, user-agents, HTTP methods, status codes). |
| **`notice.log`** | Security alerts | Potential anomalies, policy violations, or suspicious behaviors flagged by Zeek's detection scripts. |
| **`ssl.log`** | TLS/SSL handshakes | Encrypted connection metadata (SSL versions, cipher suites, server certificate details, SNI/domain names). |

**Answer the questions below**

> Review the detection evidence around 03:47 UTC and correlate it with the repeated C2 traffic. Which internal IP address originated that traffic?
> 

 10.14.30.88

![image.png](L2%20-%2012%206%20The%20Silent%20Transfer/image.png)

> Working backwards from the C2 activity, which domain was used to deliver the initial dropper to the compromised workstation?
> 

 http://cdn-updates.microsoftservice.net/

```bash
ubuntu@tryhackme:~/capstone/zeek_logs$ cat dns.log
```

> Identify the file downloaded from the delivery domain. What is its SHA256 hash?
> 

7f3b2e1a9c8d4f5e6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90

```bash
ubuntu@tryhackme:~/capstone/zeek_logs$ cat files.log
```

> Which source port did the compromised workstation use for its first connection to the C2 server?
> 

51000 

Open http.logs with nano

![image.png](L2%20-%2012%206%20The%20Silent%20Transfer/image%201.png)

> Review the TLS activity between the compromised workstation and the C2 server. What JA4 fingerprint identifies the C2 client?
> 

 t13d190900_9dc949149365_97f8aa674fd9

```bash
ubuntu@tryhackme:~/capstone/zeek_logs$ ls
conn.log  dns.log  files.log  http.log  notice.log  ssl.log
```

Open ssl.logs with nano , look for self signed certificate

> After C2 was established, how many unique internal destination IP addresses did the compromised workstation contact during its SMB discovery activity?
> 

 23

```bash
ubuntu@tryhackme:~/capstone/zeek_logs$ zeek-cut id.orig_h id.resp_h id.resp_p < conn.log   | awk -F'\t' '$1=="10.14.30.88" && $3=="445"' | cut -f2 | sort -u | wc -l23
```

> Following the SMB activity, the attacker established an RDP connection to an internal server. What is the destination IP address?
> 

 10.14.0.12

```
dns && ip.dst== 10.14.0.12
```

![image.png](L2%20-%2012%206%20The%20Silent%20Transfer/image%202.png)

> Review the DNS activity originating from the RDP destination. Which domain did the server resolve immediately before the large outbound transfer?
> 

 [backup.corpfiles-sync.com](http://backup.corpfiles-sync.com/)

```bash
ubuntu@tryhackme:~/capstone/zeek_logs$ zeek-cut ts id.orig_h query answers < dns.log \
| awk -F'\t' '$2=="10.14.0.12" && $1<1763091720' | sort -k1 -n | tail -5
```

![image.png](L2%20-%2012%206%20The%20Silent%20Transfer/image%203.png)

> Identify the archive transferred from the internal server to the external endpoint. What is its SHA256 hash?
> 

a3f8e2c1d4b7a9e0f2c3d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6

![image.png](L2%20-%2012%206%20The%20Silent%20Transfer/image%204.png)

> Inspect the application-layer contents of the C2 traffic. What command did the attacker issue to the compromised workstation?
> 

 whoami

![image.png](L2%20-%2012%206%20The%20Silent%20Transfer/image%205.png)

decode d2hvYW1p

![image.png](L2%20-%2012%206%20The%20Silent%20Transfer/image%206.png)
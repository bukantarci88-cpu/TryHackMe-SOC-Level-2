# L2 - 15.5. Conti

Some employees from your company reported that they can’t log into Outlook. The Exchange system admin also reported that he can’t log in to the Exchange Admin Center. After initial triage, they discovered some weird readme files settled on the Exchange server. Below is a copy of the ransomware note.

![](https://cdn-images.tryhackme.com/user-uploads/5de58e2bfac4a912bcc7a3e9/room-content/15db974b80239a7eb2c52fb26c458933.png)

### **Exchange Server Compromised**

Below are the error messages that the Exchange admin and employees see when they try to access anything related to Exchange or Outlook. You are assigned to investigate this situation. Use Splunk to answer the questions below regarding the Conti ransomware. Good luck!

**Exchange Control Panel**

![](https://cdn-images.tryhackme.com/user-uploads/5de58e2bfac4a912bcc7a3e9/room-content/214468bd3cc7466762b2358993bb3069.png)

**Outlook Web Access**

![](https://cdn-images.tryhackme.com/user-uploads/5de58e2bfac4a912bcc7a3e9/room-content/c7d87fb962d961d81502f02dd1fdba77.png)

```sql
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational”
```

![image.png](L2%20-%2015%205%20Conti/image.png)

**Answer the questions below**

> Can you identify the location of the ransomware?
> 

 C:\Users\Administrator\Documents\cmd.exe

Since the ransomware drops `ReadMe.txt` files, we search for Event Code 11 (file creation). Reviewing the 10 process image results reveals a misplaced `cmd.exe` binary inside `C:\Users\Administrators\Documents\cmd.exe`, which successfully answers the question.

```sql
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11 | top limit=10 Image
```

This query identifies the top 10 executable processes that created files on the host, based on Sysmon Event ID 11 logs.

![image.png](L2%20-%2015%205%20Conti/image%201.png)

> What is the Sysmon event ID for the related file creation event?
> 

 11

File creation activity is logged under Sysmon Event Code 11.

> Can you find the MD5 hash of the ransomware?
> 

290c7dfb01e50cea9e19da81a781af2c 

By filtering for the specific executable path from question 1 along with the MD5 field, the hash `290c7dfb01e50cea9e19da81a781af2c` was extracted. Submitting this MD5 string to VirusTotal produced over 60 malicious alerts, confirming the file is harmful and providing the correct answer.

```sql
index=main Image="C:\\Users\\Administrator\\Documents\\cmd.exe" MD5
```

This query searches for events involving `cmd.exe` executed from the Administrator's Documents directory and displays or filters by its MD5 hash.

![image.png](L2%20-%2015%205%20Conti/image%202.png)

> What file was saved to multiple folder locations?
> 

 readme.txt

Querying Sysmon Event Code 11 logs isolates the ransomware's drop locations by revealing widespread `readme.txt` creation within the `TargetFileName` field.

```sql
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
| stats count by TargetFilename
```

This query lists all file creation events (Sysmon Event Code 11) grouped by the created file path (`TargetFilename`), displaying the total count of times each file was created.

![image.png](L2%20-%2015%205%20Conti/image%203.png)

> What was the command the attacker used to add a new user to the compromised system?
> 

 net user /add securityninja hardToHack123$

Searching Splunk for `net user` executions exposes the exact command used by the attacker in the `CommandLine` field.

```sql
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" CommandLine="*/add*"
```

This query searches for Sysmon process creation logs where the command line execution contains the `/add` flag, typically used to detect user account creation attempts.

![image.png](L2%20-%2015%205%20Conti/image%204.png)

> The attacker migrated the process for better persistence. What is the migration target (full image path)?
> 

C:\Windows\System32\wbem\unsecapp.exe

Following a hint to search for Sysmon Event Code 8 (CreateRemoteThread), the query yielded two log entries. Reviewing the `SourceImage` and `TargetImage` fields revealed `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` injecting into `C:\Windows\System32\wbem\unsecapp.exe`.

```sql
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=8
| table SourceImage, TargetImage
```

This query identifies remote thread injection attempts (Sysmon Event ID 8) by displaying a table of the source process (`SourceImage`) injecting code into the target process (`TargetImage`).

![image.png](L2%20-%2015%205%20Conti/image%205.png)

> The attacker also injected into a system process to retrieve the hashes. What is the target process image used for getting the system hashes?
> 

 C:\Windows\System32\lsass.exe

Logs indicate `unsecapp.exe` migrated into `lsass.exe`, a critical Windows process responsible for system authentication, authorization, and credential hash management.

> What is the web shell the exploit deployed to the system?
> 

 i3gfPctK1c2x.aspx

Searching web logs for `.aspx` extensions highlighted the `cs_uri_stem` field, which displayed a highly suspicious script path that served as the answer.

```sql
index=main sourcetype=iis cs_method=POST
| search *.php* OR *.asp* OR *.aspx* OR *.jsp*
```

This query searches IIS web server logs for POST requests aimed at dynamic script endpoints (`.php`, `.asp`, `.aspx`, or `.jsp`), which is often used to detect web shell activity or file upload attempts.

![image.png](L2%20-%2015%205%20Conti/image%206.png)

> What is the command line that executed this web shell?
> 

attrib.exe  -r \\\\win-aoqkg2as2q7.bellybear.local\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx

Filtering the `CommandLine` field for references to the malicious web shell returned a single process execution log containing the required answer.

```sql
index=main i3gfPctK1c2x.aspx sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational”
```

This query searches Sysmon operational logs for any events associated with the specific ASPX file `i3gfPctK1c2x.aspx`, likely used to investigate potential web shell or malicious file activity.

![image.png](L2%20-%2015%205%20Conti/image%207.png)

> What three CVEs did this exploit leverage? Provide the answer in ascending order.
> 

CVE-2020-0796,CVE-2018-13374,CVE-2018-13379

Open-source research into Conti ransomware tactics, techniques, and procedures (TTPs) revealed a catalog of specific CVEs regularly leveraged in their campaigns.
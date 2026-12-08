# L2 - 8.5. Hunt Me I: Payment Collectors

### Task 1 - Introduction and Scenario

On **Friday, September 15, 2023**, Michael Ascot, a Senior Finance Director from SwiftSpend, was checking his emails in **Outlook** and came across an email appearing to be from Abotech Waste Management regarding a monthly invoice for their services. Michael actioned this email and downloaded the attachment to his workstation without thinking.

![The email that Michael received](https://tryhackme-images.s3.amazonaws.com/user-uploads/6490641ea027b100564fe00a/room-content/1324483d59e28d04fbc0ec5579da6c90.png)

The following week, Michael received another email from his contact at Abotech claiming they were recently hacked and to carefully review any attachments sent by their employees. However, the damage has already been done. Use the attached Elastic instance to hunt for malicious activity on Michael's workstation and within the SwiftSpend domain!

**Answer the questions below**

> What was the name of the ZIP attachment that Michael downloaded?
> 

Invoice_AT_2023-227.zip

virtualise dns 

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image.png)

 then check the domain and file.path.keyboard

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%201.png)

> What was the contained file that Michael extracted from the attachment?
> 

Payment_Invoice.pdf.lnk.lnk

file downloaded in outlook, for this reason used the command below: 
process.name: OUTLOOK.EXE AND winlog.event_id: 11 (file creation) got too many alert, for this reason checked invoice.zip

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%202.png)

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%203.png)

> What was the name of the command-line process that spawned from the extracted file attachment?
> 

powershell.exe

click to surrounding documents 

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%204.png)

you can see file and created file name

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%205.png)

> What URL did the attacker use to download a tool to establish a reverse shell connection?
> 

[https://raw.githubusercontent.com/besimorhino/powercat/master/powercat.ps1](https://raw.githubusercontent.com/besimorhino/powercat/master/powercat.ps1)

extent created process details

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%206.png)

> What port did the workstation connect to the attacker on? 19282 (above)
> 

> What was the first native Windows binary the attacker ran for system enumeration after obtaining remote access? systeminfo.exe
> 

use the command below

winlog.event_id: 1 AND process.name: (cmd.exe OR powershell.exe)  create process id 1 

After powershell execution, Attacker went to systeminfo.exe

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%207.png)

> What is the URL of the script that the attacker downloads to enumerate the domain?
> 

[https://raw.githubusercontent.com/PowerShellEmpire/PowerTools/master/PowerView/powerview.ps1](https://raw.githubusercontent.com/PowerShellEmpire/PowerTools/master/PowerView/powerview.ps1)

tried to find file winlog.event_id:11

we know path according to pic below: 

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%208.png)

 then tried to find the filepath powerview.ps

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%209.png)

checked where it came from (first alert file, 2 where it came from)

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2010.png)

> What was the name of the file share that the attacker mapped to Michael's workstation?
> 

SSF-FinancialRecords

after executes net.exe several times, install shell

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2011.png)

> What directory did the attacker copy the contents of the file share to?
> 

C:\Users\michael.ascot\downloads\exfiltration

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2012.png)

> What was the name of the Excel file the attacker extracted from the file share?
> 

ClientPortfolioSummary.xlsx (picture above)

> What was the name of the archive file that the attacker created to prepare for exfiltration?
> 

exfilt8me.zip

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2013.png)

> What is the MITRE ID of the technique that the attacker used to exfiltrate the data? T1048
> 

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2014.png)

 chunk of data transferring, it is exfiltration over alternative protocol related to DNS 

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2015.png)

> What was the domain of the attacker's server that retrieved the exfiltrated data?
> 

[haz4rdw4re.io](http://haz4rdw4re.io/)

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2016.png)

> The attacker exfiltrated an additional file from the victim's workstation. What is the flag you receive after reconstructing the file?
> 

THM{1497321f4f6f059a52dfb124fb16566e}

Look for script written in nslookup

![image.png](L2%20-%208%205%20Hunt%20Me%20I%20Payment%20Collectors/image%2017.png)

1. log RmYjEyNGZiMTY1NjZlfQ==

7. log VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm

check in cyberchef
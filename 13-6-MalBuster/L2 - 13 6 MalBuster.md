# L2 - 13.6 MalBuster

Unknown binaries can pose a significant challenge for SOC teams, making malware reverse engineering a critical step in incident response. This hands-on investigation focused on performing **static malware analysis** to identify malicious behavior, extract indicators of compromise (IOCs), and provide actionable intelligence for threat remediation.

Using dedicated analysis environments such as **FLARE VM** and **REMnux**, malware samples were examined by analyzing PE headers, file characteristics, and embedded artifacts without executing the binaries. The objective was to support SOC investigations by determining the malware's functionality and uncovering evidence that could help contain and remediate the threat.

**Answer the questions below**

> Based on the ARCHITECTURE of the binary, is malbuster_1 a 32-bit or a 64-bit application?
> 

 32-bit

Run the query: `pe-tree malbuster_1`. The **Architecture** field in `File_Header` shows **I386 (PE)**, which indicates **32-bit Windows** (whereas 64-bit shows **0x8664**).

![image.png](L2%20-%2013%206%20MalBuster/image.png)

> What is the MD5 hash of malbuster_1?
> 

 4348da65e4aeae6472c7f97d6dd8ad8f

```bash
C:\Users\Administrator\Desktop\Samples>ls 
malbuster_1  malbuster_2  malbuster_3  malbuster_4

C:\Users\Administrator\Desktop\Samples>certutil -hashfile malbuster_1 
MD5  MD5 hash of malbuster_1: 4348da65e4aeae6472c7f97d6dd8ad8f   
CertUtil: -hashfile command completed successfully.
```

> Using the hash, what is the popular threat label of malbuster_1 according to VirusTotal?
> 

 trojan.zbot/razy

![image.png](L2%20-%2013%206%20MalBuster/image%201.png)

> Based on VirusTotal detection, what is the malware signature of malbuster_2 according to Avira?
> 

 HEUR/AGEN.1306860

> malbuster_2 imports the function _CorExeMain. From which DLL file does it import this function?
> 

 mscoree.dll

![image.png](L2%20-%2013%206%20MalBuster/image%202.png)

> Based on the VS_VERSION_INFO header, what is the original name of malbuster_2?
> 

 7JYpE.exe

![image.png](L2%20-%2013%206%20MalBuster/image%203.png)

![image.png](L2%20-%2013%206%20MalBuster/image%204.png)

> Using the hash of malbuster_3, what is its malware signature based on [abuse.ch](http://abuse.ch/)?
> 

 TrickBot

![image.png](L2%20-%2013%206%20MalBuster/image%205.png)

> Using the hash of malbuster_4, what is its malware signature based on [abuse.ch](http://abuse.ch/)?
> 

  ZLoader

![image.png](L2%20-%2013%206%20MalBuster/image%206.png)

> What is the message found in the DOS_STUB of malbuster_4?
> 

 !This Salfram cannot be run in DOS mode.

![image.png](L2%20-%2013%206%20MalBuster/image%207.png)

> malbuster_4 imports the function ShellExecuteA. From which DLL file does it import this function?
> 

 shell32.dll

![image.png](L2%20-%2013%206%20MalBuster/image%208.png)

> Using capa, how many anti-VM instructions were identified in malbuster_1?
> 

 3 (Run the command `capa.exe Samples\malbuster_1`, then check how many **anti-VM rules** were triggered in the results.) 

> Using capa, which binary can log keystrokes?
> 

malbuster_3 (run the command : `capa malbuster_*` The capa output shows that malbuster_3 matches keystroke-logging capabilities. )

> Using capa, what is the MITRE ID of the DISCOVERY technique used by malbuster_4?
> 

 T1083 (run the command: `capa malbuster_4`, check the discovery section)

> Which binary contains the string GodMode?
> 

 malbuster_2 ( Run the command `strings malbuster_* | grep GodMode` shows that **malbuster_2** contains the string.)

> Which binary contains the string Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)?
> 

 malbuster_1 (run the command: `strings malbuster_* | grep "Mozilla/4.0”` )
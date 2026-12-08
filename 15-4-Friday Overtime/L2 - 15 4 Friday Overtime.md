# L2 - 15.4. Friday Overtime

**Challenge Scenario :** It's a Friday evening at PandaProbe Intelligence when a notification appears on your CTI platform. While most are already looking forward to the weekend, you realise you must pull overtime because SwiftSpend Finance has opened a new ticket, raising concerns about potential malware threats. The finance company, known for its meticulous security measures, stumbled upon something suspicious and wanted immediate expert analysis. As the only remaining CTI Analyst on shift at PandaProbe Intelligence, you quickly took charge of the situation, realising the gravity of a potential breach at a financial institution. The ticket contained multiple file attachments, presumed to be malware samples. With a deep breath, a focused mind, and the longing desire to go home, you began the process of:

1. Downloading the malware samples provided in the ticket, ensuring they were contained in a secure environment.
2. Running the samples through preliminary automated malware analysis tools to get a quick overview.
3. Deep diving into a manual analysis, understanding the malware's behaviour, and identifying its communication patterns.
4. Correlating findings with global threat intelligence databases to identify known signatures or behaviours.
5. Compiling a comprehensive report with mitigation and recovery steps, ensuring SwiftSpend Finance could swiftly address potential threats.

**Answer the questions below**

> Who shared the malware samples?
> 

Oliver Bennett

![image.png](L2%20-%2015%204%20Friday%20Overtime/image.png)

> What is the SHA1 hash of the file "pRsm.dll" inside samples.zip?
> 

9d1ecbbe8637fed0d89fca1af35ea821277ad2e8

![image.png](L2%20-%2015%204%20Friday%20Overtime/image%201.png)

> Which malware framework utilizes these DLLs as add-on modules?
> 

MgBot

![image.png](L2%20-%2015%204%20Friday%20Overtime/image%202.png)

> Which MITRE ATT&CK Technique is linked to using pRsm.dll in this malware framework?
> 

T1123

![image.png](L2%20-%2015%204%20Friday%20Overtime/image%203.png)

> What is the CyberChef defanged URL of the malicious download location first seen on 2020-11-02?
> 

hxxp[://]update[.]browser[.]qq[.]com/qmbs/QQ/QQUrlMgr_QQ88_4296[.]exe

https://www.welivesecurity.com/2023/04/26/evasive-panda-apt-group-malware-updates-popular-chinese-software/

> What is the CyberChef defanged IP address of the C&C server first detected on 2020-09-14 using these modules?
> 

122[.]10[.]90[.]12

> What is the md5 hash of the spyagent family spyware hosted on the same IP targeting Android devices in Jun 2025?
> 

951F41930489A8BFE963FCED5D8DFD79

![User profile photo.](https://tryhackme.com/_next/static/media/avatar.ebbf6d3be11b4b7c.svg)

![image.png](L2%20-%2015%204%20Friday%20Overtime/image%204.png)
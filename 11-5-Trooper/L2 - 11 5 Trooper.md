# L2 - 11.5. Trooper

Use CTI skills to reconstruct the campaign and unmask the hidden threat actor.

Task - Unmasking APT X : A multinational technology company has been the target of several cyberattacks over the past few months. The attackers have successfully stolen sensitive intellectual property and disrupted the company's operations. A threat advisory report about similar attacks has been shared, and as a CTI analyst, your task is to identify the tactics, techniques, and procedures (TTPs) being used by the threat group and gather as much information as possible about their identity and motive. For this task, you will utilize the OpenCTI platform to conduct your research.

**Lab Access:** Click the Start Machine button below. Please give OpenCTI up to five minutes to start and access the dashboard with the following link and credentials: [https://LAB_WEB_URL.p.thmlabs.com/ (opens in new tab)](https://lab_web_url.p.thmlabs.com/)

 `admin@opencti.thm`

`TryHackMe!`

**Investigation:** Begin your investigation by navigating to the **Analyses** section to open the **APT X** report. Use the provided evidence to extract TTPs and begin mapping the adversary's behavior, then pivot to data in your OpenCTI instance to finalize your threat actor profile.  

![The OpenCTI Analyses section with the Reports section and APT X report highlighted.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779855165271.png)

**Answer the questions below**

> What is the name of the phishing sub-technique used by APT X for initial access?
> 

Spearphishing Attachment

Open the APT X report, navigate to the knowledge, select external threat refernces

![image.png](L2%20-%2011%205%20Trooper/image.png)

> What is the name of the malware used by APT X?
> 

USBferry

Go to the content, read the document

![image.png](L2%20-%2011%205%20Trooper/image%201.png)

> What is the malware's STIX ID?
> 

malware--5d0ea014-1ce9-5d5c-bcc7-f625a07907d0

Go to the arsenal section, select USBferry, click to view the details

![image.png](L2%20-%2011%205%20Trooper/image%202.png)

![image.png](L2%20-%2011%205%20Trooper/image%203.png)

> Using the knowledge available for the above malware, what is the true identity of APT X?
> 

Tropic Trooper

Go to the entities section, search for malware, and select USBFerry.

![image.png](L2%20-%2011%205%20Trooper/image%204.png)

![image.png](L2%20-%2011%205%20Trooper/image%205.png)

> How many attack patterns are associated with the target APT?
> 

 40

Online check How many attack patterns are associated with the target APT Tropic Trooper ? or Open the Knowledge tab for the intrusion set (APT X / Tropic Trooper). Look at the Distribution of relations or navigate to the Arsenal > Attack Patterns section. 

> Which Microsoft Exchange RCE vulnerability has the attacker been witnessed using?
> 

 CVE-2021-34473

Open the Entity, Click on Intrusion sets**,** Click on the Knowledge tab located, Check the Arsenal Section

> What is the name of the command-line tool linked to the APT?
> 

BITSAdmin

Navigate to the left-hand navigation pane, click on the Arsenal category, and select Tools to view the linked command-line utility.

> What malware is the APT known to use for remote access?
> 

PoisonIvy

Navigate to the Knowledge tab of the intrusion set/threat actor entity. Look under the Arsenal category in the left-hand navigation pane and click on Malware

![image.png](L2%20-%2011%205%20Trooper/image%206.png)

 

> What registry key has the APT created to establish persistence on target systems?
> 

 HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell

Navigate to the Reports section via the top navigation bar to read analytical reports detailing registry modifications, or use the Observations section on the left sidebar to view host-based artifacts.

> During the stealth stage, which image file format does the group use to mask their backdoor activities?
> 

 JPG

check the MITRE ATT&CK-mapped techniques linked to the group under Techniques > Attack patterns, specifically looking for sub-techniques under Obfuscated Files or Information (Steganography / T1027.003)
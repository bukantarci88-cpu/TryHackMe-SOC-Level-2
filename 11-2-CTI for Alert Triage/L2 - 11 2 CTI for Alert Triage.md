# L2 - 11.2. CTI for Alert Triage

### Task 1 - Introduction

This room details how Cyber Threat Intelligence (CTI) streamlines alert triage, supports mature security operations, and helps analysts navigate common intel pitfalls and conflicting sources.

### Task 2 - CTI vs Lookup Tools

**Threat Intelligence vs Lookup Tools:** While **lookup tools** (like VirusTotal or AbuseIPDB) simply evaluate if a single indicator is malicious, **Cyber Threat Intelligence (CTI)** provides context—linking an indicator to specific threat actors, campaigns, related infrastructure, and your organization's history with it. L1 is about lookups and making a decision whether the activity is malicious or not, but L2 is about contextualizing the threat.

| **Question you ask** | **Lookup result** | **CTI answer** |
| --- | --- | --- |
| Is this an attack indicator? | Yes, Trojan:JS/Agent | Yes, and explains why |
| What threat actor is it tied to? | N/A | Mini Shai Hulud campaign,
TeamPCP threat group |
| What related indicators exist? | N/A | Domains, IPs, hashes, and
MITRE techniques to hunt for |
| Has my organization seen this before? | N/A | Yes, already encountered
TeamPCP activity before |

**Purpose of CTI:** Advanced Cyber Threat Intelligence (CTI) provides attack context—such as adversary motives, methods, and indicators—to help small teams speed up investigations and focus threat hunting. For enterprise organizations and law enforcement, CTI expands beyond context to support strategic defense, adversary attribution, active threat hunting, and infrastructure takedowns.

- **Attribution**: Link activity to specific threat actors, which is essential for legal action and coordinated response
- **Proactive defense**: Prepare for attacks before they happen by tracking adversary tooling and behavior
- **Information sharing**: Share indicators externally so other communities can defend against the same threats
- **Incident response**: Accelerate containment and remediation by correlating against known adversary TTPs

![Flowchart with three decision diamonds: Care who attacks you and why? Want to track the cyber news? Want to exchange IOCs with others? Any NO leads to CTI is not for you. Any YES leads to CTI is high priority to you.](https://cdn-images.tryhackme.com/user-uploads/678ecc92c80aa206339f0f23/room-content/678ecc92c80aa206339f0f23-1780975078714.svg)

**MISP and OpenCTI**

There are two popular open-source CTI platforms that serve different purposes: [MISP(opens in new tab)](https://www.misp-project.org/), which focuses on sharing and tracking individual attack indicators (IOCs), and [OpenCTI(opens in new tab)](https://github.com/opencti-platform/opencti), which goes further by connecting those indicators into full profiles of known threat actors, their tools, TTPs, and campaigns. You will practice with both in the next rooms; but for now, just note the names.

**Answer the questions below**

> Reputation lookups can support you with a verdict. What does CTI add to make sense of the attack?
> 

Context

> What is the term for mapping activity to known threat actors or APT groups?
> 

Attribution 

### Task 3 - CTI for Alert Triage

**SIEM Alert Scenario:** You're working the morning queue as an L2 analyst. L1 received a medium-severity alert and flagged it for your review. Let's see how CTI can help, starting with an input: a SIEM alert. Looking at the alert below, node.exe appears to be an infostealer, but you can't clearly classify the alert yet, and don't know which Node.js script caused the behavior.

```yaml
[SIEM Alert]
Rule Name      : Credential access attempt by untrusted process
Timestamp      : 2026-06-01 08:14:32 UTC

[Triggering Event]
event_type     : file_access
process_name   : node.exe
process_id     : 4821
process_sig    : Signed (Node.js)
user           : CORP\j.okafor
host           : WKSTN-047
accessed_files : ~/.ssh/id_rsa, ~/.aws/credentials, .env, .npmrc
```

**Step 1: Alert Triage:** As part of a regular L2 triage, you'd build a timeline of events to understand what node.exe did, what caused it to launch, and whether it is expected for a Node.js process to access development credentials. From the process tree below, you'd assume the activity started after a user opened VS Code, installed a Node.js project from there (**npm install**), which caused the Node.js process to launch a suspicious **index.js** file - all matching a supply chain pattern.

```yaml
explorer.exe          [08:06:55]
└── code.exe          [08:13:34]
    ├── npm install   [08:14:10]
    └── node index.js [08:14:32]
```

**Basic Reputation Checks:** You would then investigate the **index.js** script, either manually or in a sandbox. The script will tell you exactly what it does and prove that it is indeed an infostealer. You'd also get valuable indicators, such as its hash, notable strings, hardcoded tokens and URLs, and other IOCs you'd need for the next step, CTI analysis.

```yaml
[Static Analysis]
Analyzed File    : index.js
VT Detections    : 7/61 (InfoStealer:JS)
Notable String   : python-requests/2.31.0 (User-Agent)
Notable String   : https://api.github.com (URL Address)
Notable String   : AWS_SECRET_ACCESS_KEY (Sensitive)
SHA256           : d8d170af3de17bb9b217c52aaaffdf9395f35ef015a57ef676e406c121e5e223

[Dynamic Analysis]
High-risk        : Cloud and Kubernetes secrets enumeration
High-risk        : Enumeration of common secrets' location
Informational    : Suspicious GitHub API activity
```

**Step 2: CTI Analysis:** Even though you are sure the activity is malicious, the telemetry doesn't tell you how the attack started or how to respond to it properly. Your first instinct might be to access the workstation, collect forensic artifacts, and begin a deep triage to reconstruct the attack and identify how the supply chain attack started. But before that, try using CTI, where your steps would be:

1. Check if any indicators match events in your MISP instance (e.g., file hashes, IPs, or domains)
2. Check for OpenCTI reports matching the behavior (e.g., Node.js data stealer using GitHub API)
3. Google recent public reports by searching for keywords in quotes (e.g., "**python-requests/2.31.0**")

**Finding Public Reports:** Small SOC teams that don't have a paid subscription to CTI services like Recorded Future and aren't eligible for private CTI feeds, like those from NATO MISP, can jump straight to step #3. Check out the screenshot below. A simple Google search [revealed(opens in new tab)](https://www.microsoft.com/en-us/security/blog/2026/06/02/preinstall-persistence-inside-red-hat-npm-miasma-credential-stealing-campaign/) multiple recent threat reports, all matching the behavior you saw:

![Google search for "node.js stealer python-requests/2.31.0" showing two recent threat reports: a Microsoft blog on npm malware persistence and a Snyk blog on a Node-gyp supply chain compromise, both posted days ago.](https://cdn-images.tryhackme.com/user-uploads/678ecc92c80aa206339f0f23/room-content/678ecc92c80aa206339f0f23-1780955754029.png)

From there, you'd see that the activity matches a Miasma supply chain campaign and lists the exact NPM packages that have been compromised. These public reports will provide you with further IOCs you might have missed, suggest remediation steps, and point you in the right direction in your investigation. Note that in bigger companies, you'd rely more on private MISP or OpenCTI data than public reports (actually, you are more likely to write a public report first), but the flow would be the same.

![A ThreatLocker blog post on Red Hat npm packages compromised with a credential-stealing worm, showing a Host artifacts and execution indicators section that li…A ThreatLocker blog post on Red Hat npm packages compromised with a credential-stealing worm, showing a Host artifacts and execution indicators section that lists IOCs like preinstall lifecycle scripts running node index.js and files in /tmp.](https://cdn-images.tryhackme.com/user-uploads/678ecc92c80aa206339f0f23/room-content/678ecc92c80aa206339f0f23-1780955754063.png)

*Public reports may explain the attack chain andprovide you with further IOCs to hunt for ([ThreatLocker(opens in new tab)](https://www.threatlocker.com/blog/red-hat-npm-packages-compromised-with-credential-stealing-worm))*

**Answer the questions below**

> What anomalous user-agent did the Node.js malware use?
> 

python-requests/2.31.0

> Explore the public reports explaining the Miasma supply chain attack. Repositories of which company were compromised? (e.g., Oracle)
> 

Red Hat

### Task 4 - Reliability of Threat Intel

**Reliability of CTI Reports:** You'd then correlate your data with the report, hunt for the reported indicators, and close the alert as a True Positive. For the next alert, it might be tempting to go straight to public reports and, if the activity looks similar, triage it exactly as the report says without digging into your own logs. Such an approach will eventually cause a missed threat, because:

- A report may list only half the indicators; the REST are unique to your case
- The initial access might match, but the next steps could differ completely
- It can fool you into thinking you face a different, unrelated attack campaign
- Reports can be misleading, especially on websites that just re-post intel

REST (representational state transfer) is a software architectural style that was created to guide the design and development of the architecture for the World Wide Web. REST defines a set of constraints for how the architecture of a distributed, Internet-scale hypermedia system, such as the Web, should behave. 

***TIP**: Carefully correlate CTI reports and your SIEM data. Verify each report statement against evidence in your own logs.*

**Reliability of Indicators:** Another important thing to remember is that the mentioned indicator doesn't necessarily indicate a malicious one. Adversaries may use legitimate tools and online services to achieve malicious goals, and CTI reports often include that context alongside real malware indicators. Beginners often struggle to distinguish these two, and I have seen several cases where analysts made big mistakes after misinterpreting CTI. Here are a few examples of these mistakes:

**Example #1:** A CTI report stated that the adversary used [https://api.myip.com/(opens in new tab)](https://api.myip.com/) (a legitimate service) to query the victim's IP. The analyst found that over 20 laptops used that service in the past, and mistakenly declared them all infected.

![VirusTotal showing 200 files referring to api.myip.com, a legitimate IP-lookup service. The list mixes both malicious and benign files, illustrating why contact with that service alone does not mean infection.](https://cdn-images.tryhackme.com/user-uploads/678ecc92c80aa206339f0f23/room-content/678ecc92c80aa206339f0f23-1780961286779.png)

*Both good and bad files contact api.myip.com. Its presence in logs may hint at an attack but doesn't prove one on its own.*

**Example #2:** Another report mentioned the adversary using Cloudflare CDN for Command & Control communication. The analyst checked the Cloudflare IP on VirusTotal, saw the "red" report, and added the IP to the blocklist. Cloudflare addresses are shared across thousands of websites, so the action resulted in many False Positives.

![A VirusTotal page for the IP 188.A VirusTotal page for the IP 188.114.96.0, owned by Cloudflare, flagged as malicious by 10 of 91 security vendors. Because Cloudflare addresses are shared across many sites, such flags can produce false positives.](https://cdn-images.tryhackme.com/user-uploads/678ecc92c80aa206339f0f23/room-content/678ecc92c80aa206339f0f23-1780961286729.png)

*VirusTotal marks Cloudflare's IP address as clearly malicious. But an experienced analyst will know the VT score does not apply to CDN IPs.*

**IOC Validity Time:** Lastly, remember that even the most reliable reports from your colleagues won't be actionable after some time. For example, an AWS or DigitalOcean IP address reported as a C2 server will change ownership in a few days or weeks after the attack and then point to a legitimate website. MISP events are generally shared with a suggested validity time (also known as decay time or TTL). Still, you can also define your own validity rules for auto-blocking or alerting on indicators. For example:

- **File hashes**: Permanent blocking and alerting
- **Domain names**: 1 year for active blocking, then permanent alerting
- **IP addresses**: 14 days for active blocking, then alerting for 30-90 days

***TIP**: As in the military, intelligence becomes outdated over time. Account for it in your SOC operations*

**Answer the questions below**

> According to the validity rules, what blocking applies to file hashes?
> 

Permanent

> You should never accept a report's claim without validation. Where should you find the evidence that confirms the claim?
> 

Your logs

### Task 5 - Weighing and Making the Call

**Weighing the Intel:** Threat intelligence can be contradictory, and it takes skill to determine which sources are reliable and accurate, and which to trust first. MISP events can contain the appropriate tags to express intel origin and confidence, but some principles apply consistently:

| **#** | **Principle** | **Description** |
| --- | --- | --- |
| 1 | Activity you see with your eyes outweighs everything | If you see a confirmed malicious activity in your SIEM, CTI should only supplement it with new indicators or attribute it to a campaign, not override the logs. |
| 2 | Internal intelligence outweighs external by default | A MISP event your own CTI team authored carries more weight than an anonymous OTX pulse or public blog post. You can also clarify that intel and make it more actionable. |
| 3 | Linked indicator outweighs an independent one | An indicator linked to an active campaign and its kill chain is valuable intel. But a single reported bad domain with no linked context is no better than a VirusTotal lookup. |

**Applying Weights:** When working in a CTI team and investigating a campaign, you aggregate intel from multiple sources and decide how much uncertain information to include: create a broad MISP event that mixes solid and speculative findings, a narrow event limited to what you can prove, or a balance of the two with each attribute tagged at its own confidence. Whatever you produce, SOC teams will then weigh your report against the other intelligence they hold.

***Summary**: As a SOC analyst, weigh CTI against what you can see yourself. As a CTI producer, be precise about your confidence level.*

**Answer the questions below**

> Does internal intelligence outweigh external intelligence? (Yea/Nay)
> 

Yea

> When authoring an event, what should you be very clear and precise with?
> 

Confidence Level

### Task 6 - Challenge: The Standalone Alert

**The Standalone Alert:** Apply your CTI skills to investigate an alert and make an intel handoff note from it. You will start with a SIEM alert and use internal MISP and OpenCTI data to gather additional context. Open the static site by clicking the **View Static Site** button below and complete the two-part challenge to receive the flag.

**Answer the questions below**

> Boyko What is the flag retrieved after completing the challenge?
> 

THM{cti_is_more_than_vt_lookup!}

![image.png](L2%20-%2011%202%20CTI%20for%20Alert%20Triage/image.png)

![image.png](L2%20-%2011%202%20CTI%20for%20Alert%20Triage/image%201.png)

![image.png](L2%20-%2011%202%20CTI%20for%20Alert%20Triage/image%202.png)

### Task 7 - Conclusion

The scenario in this room gave you an overview of what a useful MISP event looks like; the next room shows you how to get there yourself.
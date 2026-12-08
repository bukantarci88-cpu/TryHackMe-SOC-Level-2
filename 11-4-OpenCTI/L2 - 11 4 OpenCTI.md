# L2 - 11.4. OpenCTI

### Task 1 - Introduction

Threat intelligence is about more than just collecting IPs and hashes, as it requires understanding the who, how, and why behind an attack. OpenCTI provides a framework for mapping these connections, turning reports into a comprehensive understanding of the threat landscape. This room introduces you to the platform's core features and shows you how to navigate and analyze threat intelligence.

### Task 2 - OpenCTI Overview

Managing Cyber Threat Intelligence (CTI) is a constant challenge, as organizations struggle to ingest, analyze, and present massive volumes of data effectively. It allows teams to store, analyze, and visualize complex threat landscapes, tracking the relationships between campaigns, malware, and IOCs back to their primary source. To build a unified view, the platform standardizes data using MITRE ATT&CK and seamlessly integrates with tools such as MISP and TheHive.

**Operational Use Cases: Who Uses OpenCTI?**

Threat intel covers everything from low-level artifacts to high-level organizational risk. Instead of letting that data sit disconnected, OpenCTI pulls it all into a unified knowledge graph. This gives different security teams a shared, readable view for hunting and tracking adversarial campaigns.

- **Government and national security**: To automate the sharing of IOCs, link incidents, prioritize threats, and coordinate responses
- **Enterprise and private sector**: To build internal threat intelligence, automate detection and hunting, and reduce response times
- **Cyber security service providers**: To centralize knowledge bases, deliver threat intelligence services to clients, and feed SIEM/EDR systems
- **Blue teams and incident response**: For threat hunting, correlating observables with campaigns and TTPs, incident management, and detection

**OpenCTI and MISP**

A range of open-source threat intelligence platforms has been made available to the cyber security community. Users who have interacted with [MISP](https://tryhackme.com/room/misp) (Malware Information Sharing Platform) in the past might wonder how these platforms differ in their offerings. Rather than viewing them as competing tools, modern security teams typically treat them as complementary parts of a pipeline. For example, threat data is frequently ingested from MISP into OpenCTI via a one-way connector to build out a more comprehensive threat profile. Let's take a closer look at their offerings below:

| **Feature** | **MISP (Event-Focused)** | **OpenCTI (Knowledge-Focused)** |
| --- | --- | --- |
| Core question | What indicators should I block and share? | Who is attacking us, why, what tools are they using, and how does it map to our organization? |
| Data focus | Technical, flat lists of indicators of compromise (IOCs) | Strategic context connecting threats, campaigns, vulnerabilities and TTPs |
| Core structure | Lightweight, event-driven indicator correlation | Interconnected knowledge graph built on the STIX standard |

### Task 3 - The Intelligence Pipeline

Before getting hands-on with OpenCTI, let's cover how data is ingested into the platform and where the data comes from. To protect an organization, security analysts cannot rely solely on a flat list of bad IP addresses. They need to understand the who, how, and why behind cyber attacks. OpenCTI achieves this by shifting from traditional static lists to a dynamic knowledge graph. But how does this data get into the platform, and how does it make sense of it all?

**Intelligence Sources**

OpenCTI doesn't come with data preinstalled. It is a collaborative platform designed to ingest data from a range of intelligence feeds, research groups, and cyber teams worldwide.

- **Structured frameworks and repositories**: Uses the MITRE ATT&CK framework and the National Vulnerability Database (NVD) to standardize behavior andexploits
- **Threat intelligence platforms**: Open-source and community sharing platforms like MISP and AlienVault OTX feed indicators directly into the platform
- **Internal threat teams**: Your organization’s private security researchers, incident response teams, and SOC analysts can manually upload custom incident files
- **Commercial threat intelligence feeds:** Premium subscription-based intelligence provided by security firms like CrowdStrike feeds data directly into OpenCTI
- **Infrastructure and OSINT trackers:** Open-source intelligence projects like Shodan and VirusTotal are monitored by platform connectors

**Getting the Data**

To handle the various data sources, OpenCTI uses [Connectors(opens in new tab)](https://docs.opencti.io/latest/deployment/connectors/) to ingest and enrich data. Connectors work in the background to fetch and normalize incoming data into a standardized layout. There are multiple connectors available, but analysts will typically use two ingestion types:

- **External input connectors**: Automatically pull threat feeds and community data into the platform
- **Internal import connectors**: Parse manually uploaded local documents like PDF reports and indicator CSVs

We can visualize this in our own OpenCTI instance by opening the **Data** tab in the sidebar menu:

1. Click **Data** in the left sidebar menu
2. Explore the available data types and ingestion frameworks
3. Select the **Connectors** tab from the sub-menu
4. Review the internal import connectors handling manual local file uploads
5. Review the listed external input connectors handling incoming live streams

![The Data tab of OpenCTI with the entities, relationships, and ingestion methods highlighted.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779423543412.png)

**The Data Language**

Once the data passes through a connector, OpenCTI needs a [unified way(opens in new tab)](https://docs.opencti.io/latest/usage/data-model/) to map it. It achieves this by structuring incoming data using the industry-standard STIX 2.1 (Structured Threat Information Expression). You can think of STIX as a universal language that enables different security tools, platforms, and teams to exchange intelligence without translation issues. Let's take a look at the STIX naming objects below to get a grasp of STIX relationships and the types of graphs and language we will encounter in later tasks:

- **STIX Domain Object (SDO)**: Represent threat objects such as attack patterns, threat actors, or a type of malware
- **STIX Cyber Observable (SCO)**: Technical indicators, such as an IP address, a domain name, or a file hash
- **STIX Relationship Objects (SRO)**: They map out the precise relationship between different SDOs and SCOs

**Example**

To visualize how these pieces lock together, let's look at the diagram below. We will start with a central threat and branch out from there.

1. Our core target is APT1. The graph shows relationships by directly attributing them to three other known threat actor aliases
2. We can pivot from organizational groups to individuals. Here, specific actors are directly attributed to the Ugly Gorilla cell
3. Next, the graph shows the specific malware families our target has been observed using in campaigns
4. Finally, further entity relationships are established by mapping the exact domain names that indicate Ugly Gorilla's presence

![An example knowledge graph within OpenCTI visualizing the relationships between entities.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779328014059.png)

### Task 4 - Navigating OpenCTI

Now that we have a solid understanding of what OpenCTI is and how data is ingested into the platform, let's get hands-on and begin exploring the user interface. When you first log into the web panel, OpenCTI presents an overview of all available intelligence data stored in your instance. This landing page displays high-level statistics, timelines, and geolocation data. It is worth noting that this dashboard is fully customizable and can be tailored to your organization's specific needs.

1. **Hot knowledge**: Entities and relationships that require analysis
2. **Cold knowledge**: The entities and relationships used for hot knowledge
3. **Entities**: Threat actors, malware families, targeted sectors
4. **Relationships**: Connections that link the data points together
5. **Reports**: Formalized intelligence documents or briefs
6. **Observables**: Raw artifacts such as IP addresses and file hashes
7. **Overview**: The top labels, active entities, and targeted countries

![The OpenCTI dashboard with corresponding numbers to highlight each section.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779328342072.png)

**Exploring Hot Knowledge: T**his section includes items that require analysis and contains information added by users or the organization managing the OpenCTI instance.

**Analyses:** Review the Analyses section in MISP to explore threat reports, malware analysis, and select the APT1 report.

1. Click **Analyses**
2. See all types of data ready for analysis
3. Select the **APT1** threat report

![The analyses section of OpenCTI, highlighting the types of analyses available and a selected threat report.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779328342047.png)

Once you've selected a report or other item for analysis, you'll have a number of options for further investigation. Let's take a look at a few interesting sections below:

1. **Overview**: Provides a high-level summary of the object or report
2. **Knowledge**: Serves as the central core of the analysis, visualizing linked intelligence data in a graph format
3. **Entities**: Displays a structured breakdown of all the specific entities, including tools, groups, malware, and tactics

![A composite of a threat report within OpenCTI showing the overview, knowledge, and entities sections.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779328342061.svg)

**Cases:** Use the Cases section as a built-in case management tool to organize incident response, track investigations, and consolidate evidence.

![The cases section of the OpenCTI platform.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779328521486.png)

**Events:** Use the Events section as a centralized log for live security telemetry and alerts to track indicators against threat intelligence profiles.

![The events section of the OpenCTI platform.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779328521476.png)

**Observations:** Explore the Observations section in OpenCTI to manage technical telemetry, observables like IP addresses, malware artifacts, and detection rules.

![The observations section of the OpenCTI platform.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779328521495.png)

**Answer the questions below**

> Check out the Poison Ivy threat report within the Analyses tab. Which campaign relied on the use of the Strategic Web Compromise attack pattern?
> 

th3bug

Go to the **analysis section**, select **Poison Ivy**, and open the **entities** tab—the campaign will be listed there.

![image.png](L2%20-%2011%204%20OpenCTI/image.png)

> When viewing the threat intelligence report for APT37, how many distinct malware entities are listed?
> 

8

Navigate to the **analysis section**, select **APT37**, open the **entities** tab, and you will find 8 malwares listed there.

![image.png](L2%20-%2011%204%20OpenCTI/image%201.png)

> Which directory path was targeted in the Exfiltration Alert case?
> 

/var/www/html/uploads/

Navigate to the **case section**, select **Exfiltration**, and read the description.

![image.png](L2%20-%2011%204%20OpenCTI/image%202.png)

### Task 5 - Exploring Cold Knowledge

Now that we have explored the first section of the OpenCTI interface, it is time to discover where that data originates. The second major navigational component, known as Cold Knowledge, serves as the platform's structural encyclopedia. While your organization's telemetry changes by the minute, this section tracks the permanent background details of the threat landscape.

**Cold Knowledge Breakdown**

**Threats:** The [Threats(opens in new tab)](https://docs.opencti.io/latest/usage/exploring-threats/) section gives you an overview of various threat actors, both groups and individuals, intrusion sets, and campaigns carried out by the threat actors.

- **Threat actors (groups)**: Actual structured malicious organizations, nation-state intelligence agencies, or other cybercriminal groups
- **Threat actors (individuals)**: Single, specific human beings known or suspected to be executing malicious cyber activity
- **Intrusion sets**: A tracked baseline of recurring technical behaviors, infrastructure patterns, malware toolkits, and adversarial habits that target similar victims. These sets can be linked to specific threat actors
- **Campaigns**: Attacks occurring over a specific period of time or targeting a specific sector or organization

![The threats section of the OpenCTI platform, highlighting the threat actors (group).](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779329003996.png)

Clicking on any entity within this section will allow you to access all knowledge available for the particular entity. Let's try it out by navigating to **Intrusion sets** and selecting **admin@338**.

![The threats section of the OpenCTI platform, highlighting the intrusion sets.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779329004006.png)

1. First, we will see the **Overview** section, similar to what we saw in the Analyses section previously
2. Selecting **Knowledge** allows you to see all data associated with the intrusion set, including campaigns, indicators, and attack patterns

![A composite of the overview and knowledge sections for the admin@338 intrusion set.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779329058362.svg)

Scrolling down in the Knowledge section reveals two further sections worth noting:

1. **Timeline**: Provides a chronological view of all related events, relationships, and activities linked to the entity
2. **Global Kill Chain**: Visually shows where the threat actor fits into the different stages of an attack

![A composite of the timeline and global kill chain sections for the admin@338 intrusion set.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779333675275.svg)

**Arsenal:** Explore the Arsenal section in OpenCTI to access technical documentation on active malware families, malicious tools, and mapped CVE exploits.

![The arsenal section of the OpenCTI platform.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779329004034.png)

**Techniques:** Explore the Techniques section in OpenCTI to review MITRE ATT&CK attack patterns, adversary behaviors, and defensive mitigation strategies.

![The techniques section of the OpenCTI platform.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779329003995.png)

**Entities and Locations:** Use the Entities and Locations sections in OpenCTI to map targeted organizations and geographic tracking data to understand intrusion contexts.

![A composite of the entities and locations sections of the OpenCTI platform.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779329004024.svg)

**Answer the questions below**

> What command has Andariel used during the Discovery phase to display TCP connections on target servers?
> 

netstat -naop tcp 

Select **Andriel** in the **threat section**, navigate to the **knowledge** tab, and view the **1 execution** listed there.

![image.png](L2%20-%2011%204%20OpenCTI/image%203.png)

![image.png](L2%20-%2011%204%20OpenCTI/image%204.png)

> Using the Arsenal section, which threat group is noted as using the DCRAT tool?
> 

 APT-C-36

Search for **DCRAT** in the arsenal section.

![image.png](L2%20-%2011%204%20OpenCTI/image%205.png)

### Task 6 - Threat Intel Investigation

You are a threat intelligence analyst at a global Managed Security Service Provider (MSSP) supporting critical infrastructure clients. A recent wave of destructive attacks has hit your client's related sectors. Your team has been tasked with profiling two emerging threats in your OpenCTI instance: the **WhisperGate** malware family and the **Saint Bear** intrusion set. Investigate and gather data from OpenCTI to build a quick intelligence brief for incident response teams. Focus on timelines and TTPs to support detection efforts. Best of luck!

![A graphic representation of an investigation with a magnifying glass.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1779329979291.svg)

**Answer the questions below**

> How many attack pattern relations are linked to the WhisperGate malware?
> 

28

![image.png](L2%20-%2011%204%20OpenCTI/image%206.png)

> Which Windows utility does WhisperGate use to disable Windows Defender?
> 

InstallUtil.exe

![image.png](L2%20-%2011%204%20OpenCTI/image%207.png)

> What native API function does WhisperGate use to shutdown a compromised host?
> 

ExitWindowsEx

![image.png](L2%20-%2011%204%20OpenCTI/image%208.png)

> What is the name of the downloader malware commonly paired with OutSteel in Saint Bear campaigns?
> 

Saint Bot

![image.png](L2%20-%2011%204%20OpenCTI/image%209.png)

> Which tool has Saint Bear used to exfiltrate data to cloud storage services?
> 

RClone

![image.png](L2%20-%2011%204%20OpenCTI/image%2010.png)

> Which Microsoft Exchange vulnerability has Saint Bear been witnessed exploiting?
> 

CVE-2022-41040

### Task 7 - Conclusion

In this room, you explored the sources of threat intelligence data and how it is ingested into the platform. You then covered the OpenCTI UI and learned how to efficiently traverse both hot (recent/high-priority) and cold (historical) knowledge sections. Finally, you wrapped it up with a realistic threat intelligence investigation, aiming to understand how specific threat groups operate and the malicious tools they deploy to target organizations.
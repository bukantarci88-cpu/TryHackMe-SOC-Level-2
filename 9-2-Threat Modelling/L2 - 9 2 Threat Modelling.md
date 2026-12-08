# L2 - 9.2. Threat Modelling

### Task 1 - Introduction

Threat Modeling helps organizations identify, prioritize, and mitigate cyber risks to protect critical assets and strengthen security resilience.

### Task 2 - Threat Modelling Overview

Threat Modeling is a structured cybersecurity process that identifies vulnerabilities, evaluates potential attack paths, prioritizes risks, and guides the implementation of effective security controls to strengthen organizational resilience. Threat modelling aims to reduce an organisation's overall risk exposure by identifying vulnerabilities and potential attack vectors, allowing for adequate security controls and strategies.  

| **Type** | **Analogy** |
| --- | --- |
| **Threat** | Occurrence of someone breaking inside your home and taking all your belongings. |
| **Vulnerability** | Weaknesses in your home security, such as broken locks or open windows. |
| **Risk** | Likelihood of being burglarised due to living in a neighbourhood with a high crime rate or a lack of an alarm system. |

![Representation of Threat, Vulnerability and Risk.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/cb02e9d8aff79e0196eb380c771147f9.png)

**High-Level Process of Threat Modelling**

1. **Defining the scope:** Identify the systems, applications, and networks included in the threat modeling exercise.
2. **Asset Identification:** Map critical assets, architecture, dependencies, and the value of sensitive information.
3. **Identify Threats:** Determine potential threats such as cyberattacks, insider threats, physical attacks, and social engineering.
4. **Analyse Vulnerabilities and Prioritise Risks:** Assess vulnerabilities and prioritize risks based on their likelihood and potential impact.
5. **Develop and Implement Countermeasures:** Apply security controls to mitigate identified risks and strengthen defenses.
6. **Monitor and Evaluate:** Continuously monitor security controls and measure the effectiveness of risk mitigation efforts.

**Collaboration with Different Teams**

| **Team** | **Role and Purpose** |
| --- | --- |
| **Security Team** | The overarching team of red and blue teams. This team typically lead the threat modelling process, providing expertise on threats, vulnerabilities, and risk mitigation strategies. They also ensure security measures are implemented, validated, and continuously monitored. |
| **Development Team** | The development team is responsible for building secure systems and applications. Their involvement ensures that security is always incorporated throughout the development lifecycle. |
| **IT and Operations Team** | IT and Operations teams manage the organisation's infrastructure, including networks, servers, and other critical systems. Their knowledge of network infrastructure, system configurations and application integrations is essential for effective threat modelling. |
| **Governance, Risk and Compliance Team** | The GRC team is responsible for organisation-wide compliance assessments based on industry regulations and internal policies. They collaborate with the security team to align threat modelling with the organisation's risk management objectives. |
| **Business Stakeholders** | The business stakeholders provide valuable input on the organisation's critical assets, business processes, and risk tolerance. Their involvement ensures that the efforts align with the organisation's strategic goals. |
| **End Users** | As direct users of a system or application, end users can provide unique insights and perspectives that other teams may not have, enabling the identification of vulnerabilities and risks specific to user interactions and behaviours. |

**Attack Trees:** Attack Trees are a threat modeling technique that visually map an attacker's goals, strategies, and attack paths, helping organizations analyze vulnerabilities and understand how threats can progress toward a target.

![Attack Tree representation of Gain unauthorised access to sensitive data.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/ab10d8571dca42dfcab63c952c436413.png)

**Answer the questions below**

> What is a weakness or flaw in a system, application, or process that can be exploited by a threat?
> 

vulnerability 

> Based on the provided high-level methodology, what is the process of developing diagrams to visualise the organisation's architecture and dependencies?
> 

Asset Identification

> What diagram describes and analyses potential threats against a system or application?
> 

attack tree

### **Task 3 - Modelling with MITRE ATT&CK**

**Attack vector:** The specific path, method, or entry point an attacker uses to breach a system.

**Attack chain:** The step-by-step sequence of actions a hacker executes—from initial access to ultimate objective—to complete a breach.

**Carbanak:** A sophisticated APT group and custom malware strain famed for stealing over $1 billion directly from financial institutions via targeted spear-phishing and ATM manipulation.

**Cobalt:** A high-profile cybercrime syndicate known for using Cobalt Strike to orchestrate massive, automated targeted attacks against banks worldwide.

MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is a comprehensive, globally accessible knowledge base of cyber adversary behaviour and tactics. Developed by the MITRE Corporation, it is a valuable resource for organisations to understand the different stages of cyber attacks and develop effective defences.

The ATT&CK framework is organised into a matrix that covers various tactics (high-level objectives) and techniques (methods used to achieve goals). The framework includes descriptions, examples, and mitigations for each technique, providing a detailed overview of threat actors' methods and tools.

As you can see in the provided link, the page contains five significant sections, namely:

1. **Technique Name and Details:** Information such as name, detailed explanation of the technique, types of data or logs that can help or detect, and platforms (Windows, MacOS, Linux) relevant to the technique.
    
    ![Name and Details under the Exploit Public-Facing Application technique.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/d9026d5ac1c84632ad1e45bd6208e7ae.png)
    
2. **Procedure Examples:** Real-world examples of how threat actors have employed the technique in their adversarial operations.
    
    ![Procedure Examples showing usage of Exploit Public-Facing Application technique.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/218fa71ca2fe34549424b82152c4b5fb.png)
    
3. **Mitigations:** Recommended security measures and best practices to protect against the technique.
    
    ![Mitigations or ways to prevent Exploit Public-Facing Application technique.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/5cb8f4b6f8351efd801b134741e41536.png)
    
4. **Detections:** Strategies and indicators that can help identify the technique, as well as potential challenges in detecting the technique.
    
    ![Examples of ways to detect Exploit Public-Facing Application technique.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/e4a542bb8405b6bdfa0cf814c50f491c.png)
    
5. **References:** External sources, reports, and articles that provide additional information, context, or examples related to the technique.
    
    ![List of additional references for Exploit Public-Facing Application technique.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/40674f569307d70862844c0fcd69d7f5.png)
    

**Applying MITRE ATT&CK in Threat Modelling Process**

MITRE ATT&CK can be integrated into our threat modelling process by mapping the identified threats and vulnerabilities to the tactics and techniques described in the ATT&CK Framework.

- **Identify Threats:** Identify potential threats that may impact the identified assets, such as cyber attacks, physical attacks, social engineering, and insider threats.
- **Map to MITRE ATT&CK:** Map the identified threats to the corresponding tactics and techniques in the MITRE ATT&CK Framework.

**Utilising MITRE ATT&CK for Different Use Cases**

MITRE ATT&CK can be used in various cases depending on your organisation's needs. 

1. **Identifying potential attack paths based on your infrastructure:** Based on your assets, the framework can map possible attack paths an attacker might use to compromise your organisation. 
2. **Developing threat scenarios:** MITRE ATT&CK has attributed all tactics and techniques to known threat groups.  
3. **Prioritising vulnerability remediation:** The information provided for each MITRE ATT&CK technique can be used to assess the significant impact that may occur if your organisation experiences a similar attack.

**Answer the questions below**

> What is the technique ID of "Exploit Public-Facing Application"? T1190
> 

![image.png](L2%20-%209%202%20Threat%20Modelling/image.png)

> Under what tactic does this technique belong? Initial Access
> 

### **Task 4 - Mapping with ATT&CK Navigator**

**ATT&CK Navigator:** Here is a brief overview of the steps and features we will utilise.

1. Creation of a new layer.
2. Searching and selecting techniques.
3. Viewing, sorting and filtering layers.
4. Annotating techniques with fills, scores and comments.

**Creating a New Layer**

To start with, let's create a new layer and choose enterprise.

![Creation of a new layer - Enterprise Matrix.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/b297cc481e64b98e727c0c2bc3c1bb78.png)

You may have observed that there are three options for creating a new layer. These layers pertain to the three MITRE ATT&CK matrices, namely:

- **Enterprise** - The Enterprise Matrix focuses on threats and techniques commonly used against enterprise networks.
- **Mobile** - The Mobile Matrix focuses on threats and techniques against mobile devices, such as smartphones and tablets.
- **ICS** - The ICS Matrix focuses on threats and techniques against industrial control systems, which control critical infrastructure, such as power plants, water treatment facilities, and transportation systems.

We have chosen the Enterprise Matrix to cover threat actors' typical techniques when targeting an organisation. After creating a new layer, you will have this view once the web page has loaded.

![Initial view of all techniques under the Enterprise matrix.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/d74cd02274b8f09d20cd6b2cf853c2a5.png)

**Searching and Selecting Techniques**

The first important feature we want to utilise in this application is the search functionality under the **Selection Controls** panel. This feature allows us to search and multi-select techniques you want to highlight or mark.

You may press the magnifier button to access the right sidebar, search using any keywords, or choose any selection under **Techniques, Threat Groups, Software, Mitigations, Campaigns, or Data Sources**.

![Search functionality example usage.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/04d12a47541923fc4a7b1ed229293fa1.png)

For a quick example, search for **APT41** and hover its entry on the **Threat Groups** section. You may observe that it will highlight all techniques attributed to this threat group. Once you click the select button, the highlighted techniques will be selected as a group and can be annotated with a score or a background fill, which will be discussed in the following instructions.

![Techniques highlighted after searching APT41.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/f11e5b772011876f8255d6abd97a1b1b.png)

After selecting the threat group, you may also observe that the deselect button now has a numerical value. This indicates the current number of chosen techniques. You may press this button to remove all your current technique selections.

![Deselect button representing the number of selected techniques.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/9e443200b84f84d93773d6294ed2745e.png)

Lastly, you may right-click any technique if you prefer to do an action on a single technique (e.g. select, add to selection, remove from selection).

![Additional actions through right-click.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/10260d2f4c50533fbc471e86ed6b0bfb.png)

**Viewing, Sorting and Filtering Layers**

We will tackle the next set of features under the **Layer Controls** panel. However, we will only focus on the following:

- Exporting features (download as JSON, Excel, SVG) - This allows you to dump the selected techniques, including all annotations. The data exported can be ingested again in the ATT&CK Navigator for future use.
- Filters - Allows you to filter techniques based on relevant platforms, such as operating systems or applications. For a quick example, the image below shows all techniques that are attributed to Office365.

![Filtered list of techniques with O365 filter.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/4ecfb35e8b4b7784e55d46e0e419980f.png)

- Sorting - This allows you to sort the techniques by their alphabetical arrangement or numerical scores. The image below shows that all techniques are arranged alphabetically.

![Example usage of sorting the techniques.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/4c4b5706ce7f8c6cefead64434592760.png)

- Expand sub-techniques - View all underlying sub-techniques under each technique, expanding the view for all techniques. You will have a similar view with the image below once you have expanded the sub-techniques.

![Expanding all sub-techniques in one view.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/57b9e0faedfe675aacbb7e039c2347bb.png)

**Annotating Techniques**

Now, the last set of features is under the **Technique Controls** panel. These buttons allow you to annotate details on selected techniques. For a quick run-through, here are the features under the panel mentioned (from left to right):

![Buttons under the technique controls.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/873f7f63e9ccdeca22cba95214f21179.png)

- Toggle state - This feature allows you to disable the selected techniques, making their view greyed-out.

![Example usage of a toggle button.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/baa4cdd097c0313b28e9f2619afd037c.png)

- Background color - This allows you to change the background color of the selected technique, for highlighting and grouping purposes.

![Example usage of changing the background colours of the techniques.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/e319c6fbf48e55db4295ffe97a2bc99c.png)

- Scoring - Allows you to rate each technique or set of techniques based on criteria depending on your needs, such as the impact of a technique.
- Comment - Allows you to add notes and observations to a technique.
- Link - Allows you to add external links, such as additional references related to the technique.
- Metadata - Allows you to add custom tags and labels to a particular technique.
- Clear annotations on selected - Remove all annotations on selected techniques.

The image below is an example of using Scoring, Comment, Link and Metadata features.

![Adding metadata on a single technique.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/a87be0e2e7f306a3ac0f52e0eacb9b7c.png)

**Utilising ATT&CK Navigator**

You are tasked to utilise the MITRE ATT&CK framework for your threat modelling exercise. The organisation you're currently working with is in the financial services industry. Given that, some known threat groups targeting this industry are:

- APT28 (Fancy Bear)
- APT29 (Cozy Bear)
- Carbanak
- FIN7 (Carbanak/Fancy Bear)
- Lazarus Group

In addition, your organisation uses the following technologies:

- Google Cloud Platform (GCP) for cloud infrastructure
- Online banking platform developed by internal developers
- A Customer Relationship Management (CRM) platform

Lastly, the critical assets that you handle based on your business stakeholders are the following:

- Customer financial data
- Transaction records
- Personally identifiable information (PII)

Given this scenario, you can use the MITRE ATT&CK framework and ATT&CK Navigator to map and understand the significant techniques attributed to the provided threat groups and those affecting GCP and web applications.

![View filtered with APT28 techniques.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/c0c43eff99b8a297d50ecc36170e0518.png)

*Techniques used by APT28*

![Techniques related to GCP.](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/cb0e387e5b693a3d6eba7b839e5aef2d.png)

*Techniques related to Google Cloud*

Once these techniques are identified, you should prioritise the potential vulnerabilities that may affect the systems that handle your critical assets (financial data, transaction records, and PII). Some of the techniques that you may consider prioritising are the following:

- **Exploit Public-Facing Application (T1190)** - Securing the public-facing application is crucial to prevent unauthorised access attempts.
- **Exploitation for Privilege Escalation (T1068)** - The prevention of escalating attackers' privileges reduces the chances of obtaining critical data only accessible to administrators.
- **Data from Cloud Storage (T1530)** - Since the cloud instance contains critical data, safeguarding the confidentiality and integrity of the data stored is crucial.
- **Network Denial of Service (T1498)** - The technique may not directly target the critical data within the cloud instance. Still, it can lead to service disruptions and potential impacts on the availability and accessibility of the data.

**Answer the questions below**

> How many MITRE ATT&CK techniques are attributed to APT33? 31
> 

![image.png](L2%20-%209%202%20Threat%20Modelling/image%201.png)

> Upon applying the IaaS platform filter, how many techniques are under the Discovery tactic? 13
> 

![image.png](L2%20-%209%202%20Threat%20Modelling/image%202.png)

### Task 5 - DREAD Framework

The DREAD framework is a risk assessment model developed by Microsoft to evaluate and prioritise security threats and vulnerabilities. It is an acronym that stands for:

| **DREAD** | **Definition** |
| --- | --- |
| **Damage** | The potential harm that could result from the successful exploitation of a vulnerability. This includes data loss, system downtime, or reputational damage. |
| **Reproducibility** | The ease with which an attacker can successfully recreate the exploitation of a vulnerability. A higher reproducibility score suggests that the vulnerability is straightforward to abuse, posing a greater risk. |
| **Exploitability** | The difficulty level involved in exploiting the vulnerability considering factors such as technical skills required, availability of tools or exploits, and the amount of time it would take to exploit the vulnerability successfully. |
| **Affected Users** | The number or portion of users impacted once the vulnerability has been exploited. |
| **Discoverability** | The ease with which an attacker can find and identify the vulnerability considering whether it is publicly known or how difficult it is to discover based on the exposure of the assets (publicly reachable or in a regulated environment). |

The categories are commonly phrased with the following questions to ingest the definitions provided above quickly:

- **Damage** - How bad would an attack be?
- **Reproducibility** - How easy is it to reproduce the attack?
- **Exploitability** - How much work is it to launch the attack?
- **Affected Users** - How many people will be impacted?
- **Discoverability** - How easy is it to discover the vulnerability?

**DREAD Framework Guidelines**

1. Establish a standardised set of guidelines and definitions for each DREAD category that provides a consistent understanding of how to rate vulnerabilities. 
2. Encourage collaboration and discussion among multiple teams. Constructive feedback from different members aids in justifying the assigned scores, which can lead to a more accurate assessment.
3. Use the DREAD framework with other risk-assessment methodologies and regularly review and update the chosen methods and techniques to ensure they remain relevant and aligned with the organisation's needs.

**Qualitative Analysis Using DREAD Framework**

The DREAD Framework is typically used for Qualitative Risk Analysis, rating each category from one to ten based on a subjective assessment and interpretation of the questions above. 

| DREAD Score | 2.5 | 5 | 7.5 | 10 |
| --- | --- | --- | --- | --- |
| Damage | Minimal infrastructure information disclosure | Minimal information disclosure related to client data | Limited PII leak | Complete data leak |
| Reproducibility | Multiple attack vectors requiring technical expertise | Minor customisation for public exploits needed | Little prerequisite technical skills needed to run the exploit | Users with public exploits can successfully reproduce the exploit |
| Exploitability | Almost no public exploits are available and need customisation of scripts | Complicated exploit scripts available in the wild | Minimal technical skills are required to execute public exploits | Reliable Metasploit module exists |
| Affected Users | Almost none to a small subset | Around 10% of users | More than half of the user base | All users |
| Discoverability | The significant effort needed to discover the vulnerability chains for the exploit to work | Requires a manual way of verifying the vulnerability | Public scanning scripts not embedded in scanning tools exist | Almost all known scanning tools can find the vulnerability |

Given this guideline, we can assess some known vulnerabilities in the application. Below is an example of scoring provided for each vulnerability.

1. Unauthenticated Remote Code Execution (Score: 8)
    - Damage (D): **10**
    - Reproducibility (R): **7.5**
    - Exploitability (E): **10**
    - Affected Users (A): **10**
    - Discoverability (D): **2.5**
2. Insecure Direct Object References (IDOR) in User Profiles (Score: 6.5)
    - Damage (D): **2.5**
    - Reproducibility (R): **7.5**
    - Exploitability (E): **7.5**
    - Affected Users (A): **10**
    - Discoverability (D): **5**
3. Server Misconfiguration Leading to Information Disclosure (Score: 5)
    - Damage (D): **0**
    - Reproducibility (R): **10**
    - Exploitability (E): **10**
    - Affected Users (A): **0**
    - Discoverability (D): **5**

**Answer the questions below**

> What DREAD component assesses the potential harm from successfully exploiting a vulnerability? Damage
> 

> What DREAD component evaluates how others can easily find and identify the vulnerability? Discoverability
> 

> Which DREAD component considers the number of impacted users when a vulnerability is exploited? Affected Users
> 

### Task 6 - STRIDE Framework

The STRIDE framework is a threat modelling methodology also developed by Microsoft, which helps identify and categorise potential security threats in software development and system design. 

| **Category** | **Definition** | **Policy Violated** |
| --- | --- | --- |
| **Spoofing** | Unauthorised access or impersonation of a user or system. | Authentication |
| **Tampering** | Unauthorised modification or manipulation of data or code. | Integrity |
| **Repudiation** | Ability to deny having acted, typically due to insufficient auditing or logging. | Non-repudiation |
| **Information Disclosure** | Unauthorised access to sensitive information, such as personal or financial data. | Confidentiality |
| **Denial of Service** | Disruption of the system's availability, preventing legitimate users from accessing it. | Availability |
| **Elevation of Privilege** | Unauthorised elevation of access privileges, allowing threat actors to perform unintended actions. | Authorisation |

To understand the framework better, let's deep-dive into each category and discuss some examples.

- Spoofing
    - Sending an email as another user.
    - Creating a phishing website mimicking a legitimate one to harvest user credentials.
- Tampering
    - Updating the password of another user.
    - Installing system-wide backdoors using an elevated access.
- Repudiation
    - Denying unauthorised money-transfer transactions, wherein the system lacks auditing.
    - Denying sending an offensive message to another person, wherein the person lacks proof of receiving one.
- Information Disclosure
    - Unauthenticated access to a misconfigured database that contains sensitive customer information.
    - Accessing public cloud storage that handles sensitive documents.
- Denial of Service
    - Flooding a web server with many requests, overwhelming its resources, and making it unavailable to legitimate users.
    - Deploying a ransomware that encrypts all system data that prevents other systems from accessing the resources the compromised server needs.
- Elevation of Privilege
    - Creating a regular user but being able to access the administrator console.
    - Gaining local administrator privileges on a machine by abusing unpatched systems.

In addition, some scenarios may cover multiple STRIDE components.

| **Scenario** | **Spoofing** | **Tampering** | **Repudiation** | **Information Disclosure** | **Denial of Service** | **Elevation of Privilege** |
| --- | --- | --- | --- | --- | --- | --- |
| **Sending a spoofed email, wherein the mail gateway lacks email security and logging configuration.** | ✔ |  | ✔ |  |  |  |
| **Flooding a web server with many requests that lack load-balancing capabilities.** |  |  |  |  | ✔ |  |
| **Abusing an SQL injection vulnerability.** |  | ✔ |  | ✔ |  |  |
| **Accessing public cloud storage (such as AWS S3 bucket or Azure blob) that handles customer data**. |  |  |  | ✔ | ✔ |  |
| **Exploiting a local privilege escalation vulnerability due to the lack of system updates and modifying system configuration for a persistent backdoor.** |  | ✔ |  |  |  | ✔ |

**Threat Modelling With STRIDE**

1. **System Decomposition:** Break down systems into components such as applications, networks, and data flows.
2. **Apply STRIDE Categories:** Analyze each component for threats using the six STRIDE categories.
3. **Threat Assessment:** Evaluate the likelihood, impact, and overall risk of identified threats.
4. **Develop Countermeasures:** Implement security controls to mitigate threats and reduce risk.
5. **Validation and Verification:** Test and verify that security controls effectively address identified threats.
6. **Continuous Improvement:** Regularly update the threat model and security measures to address evolving threats.

**Application of STRIDE Framework**

Scenario: Your e-commerce company is in the process of designing a new payment processing system. To ensure its security and minimise the risk of compromise, you are tasked to conduct a threat modelling exercise using the STRIDE framework. All your assets are stored in a secure cloud infrastructure developed by your system architects.

| **Team** | **Roles and Responsibilities** |
| --- | --- |
| **Development Team** | Responsible for building systems and applications used by the organisation. |
| **System Architecture Team** | Responsible for designing the overall architecture of the cloud services used by the organisation. |
| **Security Team** | Provide expertise on threats, vulnerabilities, and risk mitigation strategies. |
| **Business Stakeholder Team** | Provides valuable input on critical assets and business processes, and ensures alignment between the initiative and the organisation's strategic goals. |
| **Network Infrastructure Team** | Manages the organisation's network infrastructure, including servers and critical systems. |

**Answer the questions below**

> What foundational information security concept does the STRIDE framework build upon?
> 

CIA Triad

> What policy does Information Disclosure violate?
> 

Confidentiality

> Which STRIDE component involves unauthorised modification or manipulation of data?
> 

Tampering

> Which STRIDE component refers to the disruption of the system's availability?
> 

Denial of Service

> Provide the flag for the simulated threat modelling exercise.
> 

THM{m0d3ll1ng_w1th_STR1D3}

### Task 7 - PASTA Framework

PASTA (Process for Attack Simulation and Threat Analysis) is a risk-focused threat modeling framework that uses a seven-step methodology to identify threats, assess risks, simulate attacks, and prioritize security improvements.

1. **Define the Objectives:** Identify the systems, scope, security goals, and compliance requirements of the threat modeling exercise.
2. **Define the Technical Scope:** Inventory assets and understand system architecture, dependencies, and data flows.
3. **Decompose the Application:** Break down the system to identify components, entry points, trust boundaries, and attack surfaces.
4. **Analyse the Threats:** Identify potential threats from external attackers, insiders, and other threat sources.
5. **Vulnerabilities and Weaknesses Analysis:** Assess vulnerabilities and weaknesses that could be exploited by attackers.
6. **Analyse the Attacks:** Simulate attack scenarios to evaluate their likelihood, impact, and associated risks.
7. **Risk and Impact Analysis:** Implement security controls and countermeasures to reduce identified risks and strengthen security.

**PASTA Methodology Guidelines**

| **Define the Objectives** | • Set clear and realistic security objectives for the threat modelling exercise.
• Identify relevant compliance requirements and industry-specific security standards. |
| --- | --- |
| **Define the Technical Scope** | • Identify all critical assets, such as systems and applications, that handle sensitive data owned by the organisation.
• Develop a thorough understanding of the system architecture, including data flows and dependencies. |
| **Decompose the Application** | • Break down the system into manageable components or modules.
• Identify and document each component's possible entry points, trust boundaries, attack surfaces, data flows, and user flows. |
| **Analyse the Threats** | • Research and list potential threats from various sources, such as external attackers, insider threats, and accidental exposures.
• Leverage threat intelligence feeds and industry best practices to stay updated on emerging threats. |
| **Vulnerabilities and Weaknesses Analysis** | • Use a combination of tools and techniques, such as static and dynamic code analysis, vulnerability scanning, and penetration testing, to identify potential weaknesses in the system.
• Keep track of known vulnerabilities and ensure they are addressed promptly. |
| **Analyse the Attacks** | • Develop realistic attack scenarios and simulate them to evaluate their potential consequences.
• Create a blueprint of scenarios via Attack Trees and ensure that all use cases are covered and aligned with the objective of the exercise. |
| **Risk and Impact Analysis** | • Assess the likelihood and impact of each identified threat and prioritise risks based on their overall severity.
• Determine the most effective and cost-efficient countermeasures for the identified risks, considering the organisation's risk tolerance and security objectives. |

**Benefits of Using the PASTA Framework**

- **Flexible and adaptable:** Helps organizations align threat modeling activities with business objectives and compliance requirements.
- **Improves collaboration:** Brings together developers, architects, and security teams to create a shared understanding of risks.
- **Supports compliance:** Systematically identifies risks and ensures appropriate security controls are implemented.
- **Provides comprehensive risk analysis:** Uses a structured seven-step approach to identify, evaluate, and mitigate threats proactively.

**Application of PASTA Framework**
A financial organization uses the **PASTA framework** to evaluate security risks in its online banking platform. By collaborating with different teams, the organization identifies potential threats, analyzes vulnerabilities, and implements security measures to protect customer data and improve cyber resilience. 

| **Team** | **Roles and Responsibilities** |
| --- | --- |
| **Development Team** | Responsible for building systems and applications used by the organisation. |
| **System Architecture Team** | Responsible for designing the overall architecture of the cloud services used by the organisation. |
| **Security Team** | Provide expertise on threats, vulnerabilities, and risk mitigation strategies. |
| **Business Stakeholder Team** | Provides valuable input on critical assets and business processes, and ensures alignment between the initiative and the organisation's strategic goals. |

**Answer the questions below**

> In which step of the framework do you break down the system into its components?
> 

Decompose the Application

> During which step of the PASTA framework do you simulate potential attack scenarios?
> 

Analyse the Attacks

> In which step of the PASTA framework do you create an inventory of assets?
> 

Define the Technical Scope

> Provide the flag for the simulated threat modelling exercise.
> 

THM{c00k1ng_thr34ts_w_P4ST4}

### Task 8 - Conclusion

| Framework | Use Case Applications |
| --- | --- |
| MITRE ATT&CK | Unlike DREAD and STRIDE, which focus more on potential risks and vulnerabilities, ATT&CK provides a practical and hands-on approach by mapping adversary tactics.
• Assess the effectiveness of existing controls against known attack techniques used by threat actors. |
| DREAD | DREAD offers a more numerical and calculated approach to threat analysis than STRIDE or MITRE ATT&CK, making it excellent for clearly prioritising threats.

• Qualitatively assess the potential risks associated with specific threats.
• Prioritise risk mitigation based on the collective score produced by each DREAD component. |
| STRIDE | While other frameworks like MITRE ATT&CK focus on real-world adversary tactics, STRIDE shines in its structure and methodology, allowing for a systematic review of threats specific to software systems.

• Analyse and categorise threats in software systems.
• Identify potential vulnerabilities in system components based on the six STRIDE threat categories.
• Implement appropriate security controls to mitigate specific threat types. |
| PASTA | Excellent for aligning threat modelling with business objectives. Unlike other frameworks, PASTA integrates business context, making it a more holistic and adaptable choice for organisations.

• Conduct risk-centric threat modelling exercises aligned with business objectives.
• Prioritise threats based on their potential impact and risk level to the organisation.
• Build a flexible methodology that can be adapted to different organisational contexts. |

In general, all these frameworks significantly aid in reducing risks in organisations by:

- Enhancing threat awareness and identifying vulnerabilities
- Prioritising risk mitigation efforts and optimising security controls
- Continuous improvement and adaptation to evolving threats

Threat modeling frameworks provide structured approaches to identify, assess, and mitigate security risks, helping organizations reduce their attack surface and improve cyber resilience.
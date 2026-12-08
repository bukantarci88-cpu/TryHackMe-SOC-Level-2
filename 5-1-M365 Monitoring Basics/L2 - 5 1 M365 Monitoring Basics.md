# L2 - 5.1. M365 Monitoring Basics

### Task 1 - Introduction

In this room, you’ll step into that investigation and learn the role of Entra ID and M365 in modern company environments by analyzing their logs!

### Task 2 - What are Identity Providers

A **digital identity** is a set of attributes that uniquely represent an entity within a computer system. That entity can be a person, a device, or a software component. Identities are used to **authenticate** entities, **authorize** their access to resources, enable communication, and support actions such as accessing services or performing transactions.

Identities can be grouped into three categories:

- **Human identities**: Represent people, such as employees, contractors, partners, or customers.
- **Workload identities**: Represent software components, including applications, services, scripts, or containers, that need to authenticate to other systems.
- **Device identities:** Represent physical devices like desktops, laptops, mobile phones, and IoT devices. These identities are separate from the humans who use them.

An **Identity Provider (IdP)** is the system responsible for creating and managing these identities. It handles authentication (verifying identity), authorization (controlling access), and auditing by recording identity-related activity across connected services.

**Benefits of an IdP**

- **Centralized authentication and management:** All user sign-ins are handled in a single location, making it easier to manage access and investigate suspicious activity.
- **Single Sign-On (SSO):** One successful authentication grants access to multiple cloud services, improving usability while reducing password sprawl.
- **Stronger authentication:** Features such as MFA and Conditional Access can be enforced uniformly across users and applications, rather than configured per system.
- **Better visibility and logging:** Every authentication attempt generates rich identity logs, giving analysts the context needed to detect and investigate threats.

**Answer the questions below**

> What type of application is Entra ID?
> 

Identity Provider

> What type of identity is a server account?
> 

Device

### Task 3 - Identities as the Target

**Entra ID** authenticates users and authorizes access to services like Outlook, Teams, SharePoint, and internal applications. That means a single compromised account, especially a privileged one, can give an attacker legitimate access without needing malware, local system access, or a foothold inside the network.

Attackers target cloud-based identity providers because they provide:

- **Remote access from anywhere:** Authentication occurs over the internet, so attackers don’t need access to the internal network.
- **Legitimate access to multiple services via SSO:** One successful sign-in can unlock emails, files, chat, and connected apps for a user.
- **Out of the radar of traditional tools:** Firewalls and endpoint tools may see nothing suspicious because the attacker is using valid credentials or the authentication is occurring outside of their visibility.
- **Direct access to high-value resources:** Email and collaboration platforms contain sensitive data, internal communication, and often allow resetting account credentials and other authentication factors.

Common misconfigurations (or lack of configuration) that increase the risk of compromise:

- **Lack of multi-factor authentication (MFA) enforcement:** Attackers can gain access with simple stolen credentials, bypassing MFA entirely.
- **Overly permissive access policies:** Broad policies or group exclusions create gaps, allowing sign-ins from any location or exempting admin accounts from security requirements.
- **Excessive administrative privileges:** Too many admin accounts or standing privileges increase the attack surface and, if compromised, provide full tenant control.
- **Weak password policies:** Default settings may allow easily guessable passwords without protection against known breaches or common password lists.
- **Disabled authentication risk policies:** Risky authentication attempts from suspicious  or locations may be permitted if security policies aren’t enabled.
    
    IPs
    
- **Insufficient logging and monitoring:** Without active monitoring of sign-in and audit logs, suspicious activity can persist undetected for extended periods.

**Importance of Identity Logs**

- Successful and failed logins
- Reasons for failed logins (e.g., bad password)
- Account lockouts
- MFA prompts and results
- Source IP address and users' geographic location
- Device and browser information
- Client/app used to authenticate (browser, mobile app, etc.).
- Conditional Access outcomes (allowed, blocked, MFA required, etc.).

**Answer the questions below**

> What authentication resource can prevent attackers from authenticating with only a stolen password?
> 

MFA

> What can help us detect and monitor cloud identity threats?
> 

Logs

### Task 4 - Entra ID Sign-in Logs

Microsoft Entra ID generates detailed logs for every authentication attempt, configuration change, and administrative action within a tenant. These logs don't just tell you what happened, they tell you who did it, when, where from, and often why it succeeded or failed.

**Entra ID Core Components**

**1. Users and Sign-ins (Authentication):** Every time a user attempts to authenticate to any service protected by Entra ID, a record is created. This includes successful logins, failed attempts, MFA challenges, and the context around each event (IP address, location, device, application, and others).

**2. Roles and Access Decisions (Authorization):** After authentication, Entra ID determines what the user is allowed to do based on their assigned roles and permissions. Changes to these roles, group memberships, or permissions are all logged in audit events.

**Security Features:** Entra ID includes built-in security capabilities that generate their own logs:

- **Multi-factor authentication (MFA):** Logs show whether MFA was required, prompted, satisfied, or bypassed.
- **Conditional Access policies:** These policies enforce rules like "require MFA from untrusted locations." Logs show which policies were applied and their outcomes (allowed, blocked, MFA required).
- **Identity Protection:** Entra ID's native threat detection flags risky sign-ins (impossible travel, anonymous IP, password spray) and risky users.

**Exploring Entra ID Logs:** To explore the Entra ID logs and investigate the alert, we will use a Splunk instance.

**Sign-in Logs:** The alert you are tasked to investigate mentions multiple failed authentication attempts followed by a successful login. The Sign-in logs capture **every authentication attempt** made against a tenant. It will show you the brute force pattern and the moment the attacker succeeded!

In the Splunk instance, you can start hunting by filtering all the Sign-in (authentication) logs: 

List all Sign-in events

```c
index=scenario sourcetype="azure:aad:signin"
```

With this context, you can use the `errorCode` to find failure attempts and other relevant data:

List all failed Sign-ins

```c
index="scenario" sourcetype="azure:aad:signin" "status.errorCode"!=0
| stats count as event_count values(ipAddress) as ip_addresses
 values(appDisplayName) as applications values(status.errorCode) as errorCodes  by userPrincipalName
| sort - event_count
| table applications, userPrincipalName, ip_addresses, errorCodes, event_count
```

Error codes are a big ally when analyzing suspicious authentication alerts. They can help you to understand the stage of a credential attack the attacker is in. Below are common error codes:

- `50126`: Invalid username or password
- `50053`: Account locked due to too many failed attempts
- `50074`: MFA required but not provided
- `50055`: Password expired

In the same query results, you can see that all failed attempts are from the same source IP in the `ipAddress` field. This is relevant information for further investigation into what this IP address has done in the tenant.

Why IPv6 Appears in Entra ID Logs

- **Native IPv6 Connections:** Microsoft services (including M365 and Azure) fully support IPv6. If an employee logs in from a mobile network (4G/5G) or a home broadband provider that uses IPv6, Entra ID records their public IPv6 address directly.
- **VPN Bypass / Split Tunneling:** If a remote user is not routed through a legacy corporate IPv4 VPN (or if split tunneling is enabled), their local ISP's IPv6 connection will hit Entra ID directly.
- **Cellular Data Devices:** Modern smartphones almost exclusively use IPv6 natively when connecting over cellular data to reach cloud services.

Now, you can filter the successful logins from this source and validate which account was compromised and the applications the attacker accessed by changing the `<ADD-IPHERE>` placeholder to the IP address you want to investigate in the following query:

List all successful Sign-ins from an IP address

```c
index=scenario sourcetype="azure:aad:signin" "status.errorCode"=0 ipAddress="<ADD-IP-HERE>"
| stats values(ipAddress) as ip_addresses values(appDisplayName) as applications  by userPrincipalName
| table applications, userPrincipalName, ip_addresses
```

**Practice:** For this task, you will answer a couple of questions regarding this suspicious authentication. With the filter `index=scenario sourcetype="azure:aad:signin"`, you will be able to see all Sign-in logs, but feel free to use any other queries you learned in this task.

**Answer the questions below**

> What is the email address of the compromised identity?
> 

allan.smith@finegalo.thm

userPrincipalName who tried to log in. In Microsoft cloud environments, this is the user's main login identifier, formatted like an email address (e.g., [john.doe@company.com](mailto:john.doe@company.com)). appDisplayName: Represents what application the user was trying to access. This is the readable name of the service, such as Office 365 Exchange Online, Azure Portal

```jsx
index="scenario" sourcetype="azure:aad:signin" "status.errorCode"!=0
| stats count as event_count values(ipAddress) as ip_addresses
values(appDisplayName) as applications values(status.errorCode) as errorCodes  by userPrincipalName
| sort - event_count
| table applications, userPrincipalName, ip_addresses, errorCodes, event_count
```

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image.png)

> What is the IP address used by the attacker?
> 

2804:2488:7082:a4c0:fd97:b11b:9895:49c0

> What is the city of the IP address used by the attacker?
> 

Belo Horizonte

Click event, search in details

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image%201.png)

or run the query: 

```jsx
index="scenario" sourcetype="azure:aad:signin" "status.errorCode"!=0
| table application, userPrincipalName, location.city
```

> When was the first successful sign-in in the compromised account after the failure attempts?
> 

2/11/26 6:16:53.000 PM

```jsx
index=scenario sourcetype="azure:aad:signin" "status.errorCode"=0 ipAddress="2804:2488:7082:a4c0:fd97:b11b:9895:49c0"
| table _time appDisplayName, userPrincipalName
```

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image%202.png)

> What is the first application the attacker accessed after the office home page?
> 

Answer Format: The exact value of the appDisplayName field.

One Outlook Web

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image%203.png)

### Task 5 - Entra ID Audit Logs

After confirming a compromised account, the next step is to identify the changes the attacker made to it. This is where you should use **Audit Logs**. Audit logs capture administrative actions and changes made within the Entra ID environment. Below are some examples of post-compromise activities an attacker can perform, and you can hunt with logs:

- Resetting passwords to maintain access
- Adding new MFA methods or devices
- Assigning privileged roles to escalate access
- Modifying user attributes
- Registering malicious applications

**Hunting for Post-Compromise Activity:** Within the same Splunk instance, you can use the following query to filter for Entra ID audit logs and see account or environment changes:

List all Audit logs

```c
index=scenario sourcetype="azure:aad:audit"
```

Each event has its own particular properties, but you should pay additional attention to the fields below, since they appear in all events and can reveal what was changed, who changed, and the target:

- `activityDisplayName`: The detailed activity or action that was performed by a user or app. All activities that generate logs are documented on this [Microsoft page(opens in new tab)](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) (e.g., "Change user password", "Disable account").
- `initiatedBy`: The account or app that performed the action. When the source of the action is a user account, this field contains its email address. In the case of an app, it will have the app name.
- `targetResources`: The account or object that has been changed or affected by an action.

With that context, you can query specifically for the changes related to the compromised account you found in the previous task by using its user email address and changing the `<ADD-USER-EMAIL>` placeholder in the following queries:

List changes targeting a specific user

```c
index=scenario sourcetype="azure:aad:audit" targetResources{}.userPrincipalName="<ADD-USER-EMAIL>"
| eval initiator=coalesce('initiatedBy.user.userPrincipalName', 'initiatedBy.app.displayName')
| sort - _time
| table _time, initiator, activityDisplayName, result, targetResources{}.userPrincipalName
```

List changes performed by a user

```c
index=scenario sourcetype="azure:aad:audit" initiatedBy.user.userPrincipalName="<ADD-USER-EMAIL>"
| sort - _time
| table _time, initiatedBy.user.userPrincipalName, activityDisplayName, result, targetResources{}.userPrincipalName
```

**Practice:** With the filter `index="scenario" sourcetype="azure:aad:audit"`, you will be able to see all Audit logs, but feel free to use any other queries you learned in this task. 

**Answer the questions below**

> What was the first change made by the attacker in the compromised user account?
> 

User started security info registration

```jsx
index=scenario sourcetype="azure:aad:audit" targetResources{}.userPrincipalName="allan.smith@finegalo.thm"
| eval initiator=coalesce('initiatedBy.user.userPrincipalName', 'initiatedBy.app.displayName')
| table _time, initiator, activityDisplayName, result, targetResources{}.userPrincipalName
```

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image%204.png)

> What is the activityDisplayName that reveals all the details of the modified properties in a user?
> 

Update user

> What is the second change made in the account?
> 

Reset password (self-service)

### Task 6 - M365 Introduction

Microsoft 365 (M365) is a collection of cloud-based productivity and collaboration services tied to Entra ID identities. Once a user authenticates through Entra ID, they gain access to services like:

- **Exchange Online (Outlook):** Email, calendars, and mailbox management
- **SharePoint Online:** Document storage, file sharing, and team sites.
- **OneDrive:** Personal cloud storage.
- **Teams:** Chat, meetings, and collaboration.
- **Other services:** Power BI, Dynamics, and various Microsoft apps.

![Screenshot of the M365 apps page.](https://cdn-images.tryhackme.com/user-uploads/68dac5d6d4d4f23175b3296f/room-content/68dac5d6d4d4f23175b3296f-1771009103968.png)

For an attacker with valid credentials, M365 services provide:

- **Access to sensitive communications:** Email contains business decisions, credentials, financial information, and confidential discussions.
- **Document repositories:** SharePoint and OneDrive store the company's intellectual property, customer data, and strategic plans.
- **Persistence mechanisms:** Mailbox rules, forwarding rules, and application permissions allow attackers to maintain access even after password changes.
- **Further credential harvesting:** Attackers can search for credentials, API keys, or sensitive information in emails and files.

**M365 Relevant Logs:** M365 generates detailed audit logs for user and administrative actions across all services. These logs are centralized in the **Unified Audit Log**, which captures events from Exchange, SharePoint, OneDrive, Teams, and other M365 services. Below are some key log categories relevant to investigations:

**Exchange (Mailbox) Logs:**

- Mailbox access and email operations (read, send, delete)
- Mailbox rule creation (often used for persistence or email exfiltration)
- Mailbox permission changes
- Forwarding rule creation

**SharePoint and OneDrive Logs:**

- File accessed, downloaded, or modified
- File sharing and permission changes
- Folder operations

**General M365 Activity:**

- Application permissions granted
- Service configurations changed
- Administrative actions performed

### Task 7 - M365 Audit Logs

In the Splunk instance, you can filter M365 unified audit logs with:

List all M365 Audit logs

```c
index="scenario" sourcetype="o365:management:activity"
```

Again, each event has its own specific structure, but below are key fields in M365 audit logs that appear in all log types:

- `Operation`: The specific action performed (e.g., "New-InboxRule", "FileAccessed", "Send").
- `UserId`: The account that performed the action, usually an email address.
- `ClientIP` or `ClientIPAddress`: The source IP address (Note that sometimes this information can be an Office 365 IP address. Ensure you always check the registrant for ClientIP).
- `Workload`: The M365 service where the action occurred (Exchange, SharePoint, OneDrive).
- `ObjectId`: The target resource (email address, file path, mailbox).

![Screenshot of Splunk query showing how Microsoft IPs can appear in M365 logs.](https://cdn-images.tryhackme.com/user-uploads/68dac5d6d4d4f23175b3296f/room-content/68dac5d6d4d4f23175b3296f-1771009784255.png)

**Hunting for Post-Compromise M365 Activities:** For your investigation into M365 logs, identifying suspicious activities on the compromised account is essential. You will further explore these attackers' techniques in this module. For now, here are some common post-compromise activities you should be aware of:

**Mailbox Manipulation:**

- Creation of inbox rules to delete, forward, or move emails
- Mass email deletion or moves to the deleted items
- Emails sent to external addresses
- Access from unusual IP addresses or locations

**File Operations:**

- Mass file downloads from SharePoint or OneDrive
- Access to sensitive or executive-level documents
- File sharing to external domains
- Downloads of files the user wouldn't normally access

Below is an enhanced Splunk query that might help you as a starting point to identify what the attacker did with the user account you found in task 4 by replacing the `<ADD-USER=EMAIL>` placeholder:

List actions performed by a user

```c
index="scenario" sourcetype="o365:management:activity" UserId="<ADD-USER-EMAIL>"
| sort - _time
| eval sourceIP=coalesce('ClientIP', 'ClientIPAddress')
| table _time, Operation, UserId, sourceIP, Workload, ObjectId
```

**Practice:** With the filter `index="scenario" sourcetype="o365:management:activity"`, you will be able to see all M365 audit logs, but feel free to use any other queries you learned in this task.

**Answer the questions below**

> What is the application used by the attacker?
> 

Exchange

```jsx
index="scenario" sourcetype="o365:management:activity" UserId="allan.smith@finegalo.thm"
| sort - _time
| eval sourceIP=coalesce('ClientIP', 'ClientIPAddress')
| table _time, Operation, UserId, sourceIP, Workload, ObjectId
```

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image%205.png)

> What is the change made in the user application by the attacker?
> 

New-InboxRule

> What is the subject of the email message sent by the attacker?
> 

URGENT: Approval for new internal VPN Access

```jsx
index="scenario" sourcetype="o365:management:activity" UserId="allan.smith@finegalo.thm”
```

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image%206.png)

> When did the attacker access the response to the message?
> 

2/11/26 6:20:09.000 PM

> Which path was the response stored in?
> 

\Deleted Items

![image.png](L2%20-%205%201%20M365%20Monitoring%20Basics/image%207.png)

### Task 8 - Conclusion

- Learned why attackers target Entra ID and M365, and the common gaps they exploit.
- Learned that the real power of these log sources lies in correlating them to build a complete timeline of an attack.
- Understand that Entra ID Sign-in logs are the investigation starting point to identify:
    - Suspicious authentication attempts.
    - If an attacker successfully authenticates.
    - The location from which the authentications are coming.
- Understand that Entra ID Audit logs help you to identify privilege escalation or persistence at the identity level.
- Understand that M365 Audit logs help you to identify what the attacker did with legitimate access in the company's applications, such as Outlook, SharePoint, and others.
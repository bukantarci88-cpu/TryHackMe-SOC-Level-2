# L2 - 4.1. Monitoring Active Directory

### Task 1 - Introduction

AD is the identity backbone of most enterprise networks, making it a primary target for attackers. AD generates thousands of events per hour, including authentication requests, group changes, service tickets, and failed logins. Most of this activity is completely normal.

### Task 2 - AD Traffic and Logging

**Protocol Summary**

| **Protocol** | **Ports** | **What It Does** | **Normal Usage** |
| --- | --- | --- | --- |
| Kerberos | 88 | Default authentication in AD | User logins, service access, ticket requests |
| LDAP | 389, 636, 3268, 3269 | Directory queries and modifications | User lookups, group membership checks, and address book queries |
| SMB | 445 (139 for legacy NetBIOS sessions) | File sharing, remote administration | Accessing shared folders, printers, and administrative tools |
| RDP | 3389 | Interactive remote desktop | Help desk support, server administration |
| Name Resolution (Legacy) | 137, 138, 5355 | NetBIOS (TCP/UDP - 137/138) and LLMNR (5355) | Fallback when DNS fails, for older applications |

### Task 3 - Authentication Events

In this room, we focus on domain authentication using two protocols: modern Kerberos and legacy NTLM.

**Domain Users vs Local Users** 

- **Domain users** authenticate against the Domain Controller. Their credentials are stored in the AD database (`NTDS.dit`). When they log in, the DC is involved, so events appear on the DC.
- **Local users** authenticate against the local **Security Account Manager** (`SAM`) database on each machine. The DC isn't involved, so events only appear on that specific machine.

| **User Type** | **Credentials Stored** | **Where Authentication Events Appear** |
| --- | --- | --- |
| Domain user | NTDS.dit (on DC) | Domain Controller |
| Local user | SAM (on local machine) | Local machine only |

Domain Controller logs provide a centralized, domain-wide view of user activity across multiple workstations, whereas local logins are confined strictly to individual workstation security logs.

**Kerberos Authentication:** Kerberos is a ticket-based authentication protocol used by Active Directory to verify user identity without sending passwords over the network. When a user authenticates, they first request a Ticket Granting Ticket (TGT) from the Domain Controller. This TGT is then used to request service tickets (TGS) for specific resources. Each step generates a particular event:

![Diagram showing the three-step Kerberos authentication flow: TGT request to DC, TGS request for a service, and session creation on the target](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770157962524.svg)

| **Step** | **What Happens** | **Event ID** | **Where Logged** |
| --- | --- | --- | --- |
| 1 | User requests a TGT | 4768 | Domain Controller |
| 2 | User requests a TGS | 4769 | Domain Controller |
| 3 | User creates a session on the target | 4624 | Target server |

This is how it appears in logs:

![Kerberos events as they appear in logs](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770130895293.svg)

**What if the user enters the wrong password or the authentication fails for any other reason?** The pre-authentication step fails, generating Event 4771 on the Domain Controller. We'll see 4771 events regularly in environments where users sometimes forget or mistype their passwords.

**Encryption Types in 4768/4769:** Tickets usually are encrypted, and AD uses two encryption types for this:

- **RC4** encryption appears in environments with older systems or applications that don't support AES.
- And **AES-256** encryption, which modern systems use.

Understanding what should usually appear in our environment helps us determine which encryption types to expect and where they come from.

| **Value** | **Algorithm** | **When You See It** |
| --- | --- | --- |
| 0x12 | AES-256 | Modern systems, Windows 2008+ domain functional level |
| 0x17 | RC4-HMAC | Legacy systems, older applications, cross-forest trusts |

 **TGT requests in Splunk** 

```sql
index=* EventCode=4768
| table _time, Account_Name, Client_Address, Ticket_Encryption_Type
```

This shows us:

- Who tried to authenticate ( `Account_Name`),
- When ( `_time`),
- From which machine ( `Client_Address`),
- And the encryption type for the ticket requested ( `Ticket_Encryption_Type`).

**NTLM Authentication:** NTLM is a legacy authentication protocol used when Kerberos is unavailable. This happens when accessing resources by IP address, when the target system cannot be found in DNS, or during authentication to non-domain systems.

| **Step** | **What Happens** | **Event ID** | **Where Logged** |
| --- | --- | --- | --- |
| 1 | The target server asks the DC to validate credentials | 4776 | Domain Controller |
| 2 | Session created on target | 4624 | Target server |

![Diagram showing the two-step NTLM authentication flow: target server forwards credentials to DC for validation, then session is created on the target](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770233261725.svg)

Event 4776 appears on the Domain Controller when NTLM credentials are validated. Common scenarios include:

- Accessing file shares by IP address ( `\\10.0.1.50\Shared`)
- Legacy applications that don't support Kerberos
- Authentication across untrusted domains

To view NTLM authentication attempts on the DC in Splunk:

```sql
index=* EventCode=4776
| table _time, Logon_Account, Source_Workstation
```

This shows us:

- Which account was authenticated ( `Logon_Account`),
- From which machine ( `Source_Workstation`).

Meanwhile, on the target host, it appears as follows:

```sql
index=* EventCode=4624 Account_Name=michelle.smith Authentication_Package=NTLM
| table _time host user Workstation_Name Source_Network_Address Authentication_Package
```

NTLM authentication is less common than Kerberos in modern environments. If we see high volumes of Event 4776, this may indicate misconfigured systems, legacy applications, or services accessing resources by IP instead of hostname.

**Answer the questions below**

> Which file stores domain user credentials on the domain controller?
> 

NTDS.dit

> A local user authenticates to a workstation. Will this generate any events on the Domain Controller?
> 

Nay

> What Event ID is generated when a user requests a TGT?
> 

4768

> In win index in Splunk, how many unique accounts requested TGTs in the dataset across all time?
> 

14 

```jsx
index=win EventCode=4768 
| dedup Account_Name
| table _time, Account_Name, Client_Address, Ticket_Encryption_Type
```

### Task 4 - Accounts, Groups and Resource Access Events

Authentication events tell us who connected.  

**Account Lifecycle Events:** Every user account in Active Directory goes through a lifecycle:

- Account creation,
- Password resets,
- Occasional lockouts,
- And eventually, deactivation when someone leaves.

These routine administrative actions generate specific Event IDs that create a baseline of normal activity.

| **Event ID** | **What Happened** |
| --- | --- |
| 4720 | Account created |
| 4722 | Account enabled |
| 4724 | Password reset attempted |
| 4725 | Account disabled |
| 4740 | Account locked out |

In a typical environment, account lifecycle events follow predictable patterns:

- When HR onboards a new employee, IT creates their account (4720) and enables it (4722).
- When the employee forgets their password, the help desk resets it (4724).
- When they eventually leave the company, IT deactivates the account (4725).

To see what accounts were created in our environment, when, and by whom, we can use this Splunk query:

```sql
index=* EventCode=4720
| table _time, SAM_Account_Name, Subject_Account_Name
```

The The `SAM_Account_Name` field shows the account that was created, while`Subject_Account_Name` shows which admin account created it.

**Group Membership Events:** Adding someone to a privileged group is one of the fastest ways an attacker can escalate from an initial foothold to domain-wide control and establish persistence. Fortunately, Windows logs every security group membership change with dedicated Event IDs.

| **Event ID** | **What Happened** | **Group Scope** |
| --- | --- | --- |
| 4728 | Member added to the global security group | Domain-wide |
| 4732 | Member added to local security group | Machine-level (domain local on DCs) |
| 4756 | Member added to universal security group | Entire forest |

Active Directory uses different group scopes (global, domain local, and universal) to organize users and control access. The naming can be confusing (e.g., global groups are actually scoped to a single domain, not globally). For monitoring purposes, what matters is that **all three Event IDs indicate someone was added to a security group**. Watch all of them, especially for privileged groups like Domain Admins, Enterprise Admins, and local Administrators.

![Event viewer showing group membership change details](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770237504840.png)

On domain controllers, we can see these groups when right-clicking on a specific OU **→** New**→** Group:

![AD group scope selection in Active Directory Users and Computers](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770237504889.svg)

To see group membership changes for any of these groups, we can run the following Splunk query:

```sql
index=* (EventCode=4728 OR EventCode=4732 OR EventCode=4756)
| table _time, Member_Account_Name, Group_Name, Subject_Account_Name
```

This shows us:

- Who was added ( `Member_Account_Name`),
- Which group they were added to ( `Group_Name`),
- And who made the change ( `Subject_Account_Name`).

**Directory Service Events:** Event 5136 logs attribute-level modifications to Active Directory objects. Unlike Event 4728, which only indicates that someone was added to a group, Event 5136 shows the specific LDAP attribute that changed and its new value.

These are the attributes we'll see most often:

- `userAccountControl` - Account status changes (disabled, password never expires, etc.)
- `servicePrincipalName` - SPN modifications
- `scriptPath` - Logon script path (scripts that run when users log in)
- `member` - Group membership modifications at the attribute level
- `displayName`, `description`, `title` - User information fields

For example, when an IT administrator configures a logon script for a user, Event 5136 captures the exact path:

In this case, we can see that a logon script was configured for a user who made the change (`Subject_Account_Name: adm-luke.sullivan`), and the script path. Monitoring these changes helps verify that configuration modifications are made by authorized administrators and align with our change management process.

**Tracking GPO Modifications:** One important use case for Event 5136 is monitoring changes to Group Policy Objects. GPOs allow administrators to manage configuration across the domain centrally. A single GPO can deploy software, configure security settings, or change audit policies on thousands of machines at once.

To view GPO modifications in Splunk:

```sql
index=* EventCode=5136 Class="groupPolicyContainer"
| table _time, Subject_Account_Name, DN, LDAP_Display_Name, Value
| sort - _time
```

[](https://cdn-images.tryhackme.com/room-icons/68d2c1e7ab94268f6271de1d-1771765213861)

**Note:** This query won't return results on the attached VM since no GPO modifications occurred during the captured time window. The screenshot below shows what the output looks like in an environment where GPOs were modified.

![Splunk output for GPO modifications via Event 5136](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770303382413.png)

This query returns all GPO changes, showing us:

- Who modified ( `Subject_Account_Name`),
- Which GPO was affected (`DN`),
- And what changed (`LDAP_Display_Name` and `Value`).
    - `gPCFileSysPath`, which shows the `SYSVOL` for the group policy being configured.
    - `versionNumber` attribute (indicates modification count)

This visibility tells us when GPO objects are created, renamed, or modified. The `displayName` and `DN` fields help us identify which GPO was touched, and `Subject_Account_Name` shows who made the change.

[](https://cdn-images.tryhackme.com/room-icons/68d2c1e7ab94268f6271de1d-1771765213861)

**Note**: While Event 5136 captures changes to GPO metadata stored in Active Directory (such as the GPO's name, version number, or `SYSVOL` path), it doesn't capture changes to the policy settings configured within the GPO. For example, if an administrator changes a password policy from 10 characters to 14 characters, Event 5136 will show the GPO's `versionNumber` incrementing, but not what specific setting changed. The actual policy configurations are stored in `SYSVOL` files, which require separate monitoring.

**Logon Events:** Every time someone authenticates to a system, Windows records whether the authentication succeeded or failed. These events capture interactive logins at a workstation, network connections to file shares, RDP sessions, and service accounts starting background processes.

Understanding logon events helps us answer fundamental questions during investigations:

- Who accessed this system?
- When?
- From where?
- And did they succeed?

| **Event ID** | **What Happened** |
| --- | --- |
| 4624 | Successful logon |
| 4625 | Failed logon |

**Understanding Logon Types:** The The `LogonType` field tells us what kind of activity generated the logon event. For example:

- A Type 2 means someone sat down at a keyboard.
- A Type 3 means they accessed a file share remotely.

Knowing the difference helps us interpret whether the activity makes sense for that account and context.

| **Type** | **Meaning** | **Example** |
| --- | --- | --- |
| 2 | Interactive | User at keyboard, physical console |
| 3 | Network | File share access, WMI queries, remote administration |
| 4 | Batch | Scheduled tasks running under a user account |
| 5 | Service | Windows services starting under a service account |
| 7 | Unlock | User unlocking a previously locked workstation |
| 10 | RemoteInteractive | RDP session |

To see the distribution of logon types in our environment, we run:

```sql
index=* EventCode=4624
| stats count by Logon_Type
| sort -count
```

![Splunk output showing logon type distribution](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770148705900.png)

The results show us which logon types are most common.

[](https://cdn-images.tryhackme.com/room-icons/68d2c1e7ab94268f6271de1d-1771765215788)

**Tip**: In most environments, Type 3 (network) will dominate because file share access and remote administration generate large volumes. Type 2 and Type 10 represent actual user sessions and should be of lower volume.

**Answer the questions below**

> In Splunk, what field contains the group name?
> 

Group_Name

> In Splunk, what is the MOST common logon type in the dataset?
> 

3

### Task 5 - Understanding Baseline Activity

**Volume is Normal:** Looking at AD logs might seem overwhelming. A single user accessing a file share generates multiple events. Multiply that by hundreds or thousands of users, and we're looking at massive event counts. Some rough numbers for a 500-user environment:

| **Event** | **Typical Daily Volume** |
| --- | --- |
| 4769 (TGS requests) | 50,000 to 100,000+ |
| 4768 (TGT requests) | 5,000 to 10,000+ |
| 4624 (logons) | Varies widely by server role |

This volume isn't a problem because it's completely normal. Our job isn't to review every event, but to find the anomalies hiding in the noise.

**Computer Accounts ($):**  Computer accounts in AD end with a `$` character (e.g., `THM-DC$`, `THM-IT-DESK$`). These accounts authenticate constantly for machine-to-machine communication, system updates, and automated processes. Computer accounts can generate 70-80% of all Kerberos traffic in busy environments. When investigating user activity, we typically want to filter out non-human activity to focus on human behavior.

To see the difference, we can compare the total count of authentication events for computer accounts vs user accounts using the following Splunk query:

```sql
index=* EventCode IN (4624, 4768, 4769)
| eval AccountType=if(like(Account_Name, "%$%"), "Computer Account", "User Account")
| stats count by AccountType, EventCode
| sort AccountType, -count
```

We can see that computer accounts have 1500+ successful login events, while user accounts have 350+ login events. This shows that filtering out these computer accounts can make a huge difference during investigations.

**Common Service Name Patterns:** When we look at 4769 events, the `Service_Name` field tells us what resource was accessed:

| **ServiceName Pattern** | **What It Represents** |
| --- | --- |
| krbtgt | TGT renewal requests |
| cifs/THM-SHR-SRV | File share access |
| ldap/THM-DC | Directory queries |
| http/THM-WEB-SRV | Web application access |
| MSSQLSvc/THM-SQL-SRV | SQL Server access |
| HOST/THM-IT-DESK | General host services |

These patterns represent our baseline of normal activity. When we see a service name that doesn't fit these patterns, that's something worth investigating more closely.

**Service Account Patterns:** Service accounts follow predictable patterns. Same sources, same destinations, same times. Understanding these patterns helps us recognize what's normal for our environment:

| **Account Type** | **Expected Pattern** |
| --- | --- |
| SQL service accounts | Access database servers from application servers |
| Backup service accounts | Access file shares from backup servers, typically overnight |
| Monitoring accounts | Query multiple systems at regular intervals |
| Admin accounts | Access from designated admin workstations during business hours |

**Stack Counting Technique:** Stack counting (also known as long-tail analysis) is one of the most useful techniques for detecting anomalies. It's simply counting how many times each value appears, sorting the results by frequency, and then focusing your attention on the rare events at the bottom of the list. We demonstrate this technique using Event 4769 because it shows service ticket requests, which reveal what resources users accessed and how frequently. High-volume activity is normal, but rare activity often indicates anomalies worth investigating.

For example, to find suspicious accounts using stack counting:

```sql
index=* EventCode=4769 NOT Account_Name="*$*"
| stats count by Account_Name
| sort -count
```

As shown in the results above:

- **Top results** show our baseline: normal, expected accounts accessing services regularly
- **Bottom results** show rare events: accounts that only appeared once or twice, which is where anomalies typically hide

If 90% of our service ticket requests come from known, authorized accounts in our environment, that's normal. But if we see an account at the bottom that only requested one or two service tickets, that stands out precisely because it's rare and deserves investigation.

This technique applies to any field in any event type, for example:

- Stack count by `Account_Name` to find unusual user accounts
- Stack count by `Client_Address` to find unusual source IPs
- Stack count by `Service_Name` to find unusual services being accessed
- Stack count by `Ticket_Encryption_Type` to find unusual encryption methods

The rare values at the bottom are where we focus our investigation efforts.

**Time-Based Patterns:** Timing matters when evaluating whether activity is normal. Business applications are accessed during work hours, backup services run overnight, and batch jobs run within scheduled windows. When we see activity, we should ask ourselves whether the timing makes sense for that account and its purpose.

Understanding these patterns for our environment helps us know what to expect:

| **Activity** | **Expected Time** |
| --- | --- |
| User logins | Business hours (8 AM - 6 PM) |
| Backup account activity | Overnight (midnight - 4 AM) |
| Batch job accounts | Scheduled windows |
| Admin account usage | During maintenance windows |

Understanding these patterns helps us recognize when something deviates from the norm.

**Answer the questions below**

> What character suffix identifies computer accounts in AD?
> 

$

> Using Event ID 4769, what is the MOST frequently requested service?
> 

THM-DC$

```jsx
index=* EventCode=4769 NOT Account_Name="*$*" 
| stats count by Service_Name
| sort -count
```

### Task 6 - Audit Policy Configuration

**Advanced Audit Policy Configuration:** The **Advanced Audit Policy Configuration** is found in Group Policy at: **Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies** as shown below:

![Group Policy Management Editor showing Advanced Audit Policy Configuration](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770149572975.png)

Here are the minimum settings for full AD visibility:

| **Category** | **Subcategory** | **Setting** | **Events Generated** |
| --- | --- | --- | --- |
| Account Logon | Credential Validation | Success, Failure | 4776 (NTLM) |
| Account Logon | Kerberos Authentication Service | Success, Failure | 4768, 4771 |
| Account Logon | Kerberos Service Ticket Operations | Success, Failure | 4769 |
| Account Management | User Account Management | Success, Failure | 4720, 4722, 4724, 4725 |
| Account Management | Security Group Management | Success, Failure | 4728, 4732, 4756 |
| DS Access | Directory Service Changes | Success, Failure | 5136 |
| Logon/Logoff | Logon | Success, Failure | 4624, 4625 |
| Object Access | File Share | Success | 5140 |

After we have seen what each of these events captures in the previous tasks, this table should make more sense to us now. Each subcategory controls whether those specific events get logged.

**Verifying Your Configuration:** In a production environment, we can check current audit settings on a Domain Controller either from **Group Policy Management Editor** as shown above, or by running the following commands:

```powershell
# View all audit policy settings
auditpol /get /category:*
```

![Command output showing all audit policy categories and their current settings](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770149572968.png)

```powershell
# View specific subcategory
auditpol /get /subcategory:"Kerberos Service Ticket Operations"
```

![Command output showing the Kerberos Service Ticket Operations subcategory set to Success and Failure](https://cdn-images.tryhackme.com/user-uploads/68d2c1e7ab94268f6271de1d/room-content/68d2c1e7ab94268f6271de1d-1770149573244.png)

The output shows current audit settings. Each subcategory should show "Success and Failure" for the categories listed above.

**Answer the questions below**

> What command displays all current audit policy settings on a domain controller?
> 

auditpol /get /category:*

### Task 7 - Scenario: New Employee Onboarding Audit

**Scenario:** A new employee joined the company's marketing department yesterday. As part of the security team's onboarding verification process, we need to audit their account creation and first-day activity to ensure everything looks normal. Use what you learned in the previous tasks to investigate this user activity in Splunk.

**Answer the questions below** 

> What is the name of the newly created account?
> 

nathan.brooks

```jsx
index=* action=created
```

or

```jsx
index=* EventCode=4720
| table -time, SAM_Account_Name, Subject_Account_Name
```

![image.png](L2%20-%204%201%20Monitoring%20Active%20Directory/image.png)

> What group was this user added to?
> 

adm-luke.sullivan

![image.png](L2%20-%204%201%20Monitoring%20Active%20Directory/image%201.png)

> What group was this user added to?
> 

Marketing

```jsx
index=* (EventCode=4728 OR EventCode=4732 OR EventCode=4756)
| table -time, Member_Account_Name, Group_Name, Subject_Account_Name
```

> What was the source IP address of nathan.brooks's first TGT request?
> 

10.5.50.12

```jsx
index=* EventCode=4768 Account_Name=nathan.brooks 
| table -time, src_ip, Account_Name, Client_Address, Ticket_Encryption_Type
```

![image.png](L2%20-%204%201%20Monitoring%20Active%20Directory/image%202.png)

### Task 8 - Conclusion

- Kerberos, LDAP, SMB and RDP generate most AD traffic, and understanding them helps us interpret events.
- Authentication events appear on DCs, logon sessions appear on targets, and we need both.
- Without proper configuration, many events aren't logged at all.
- Thousands of events per day are expected. Use stack counting to find anomalies.
- Individual events are data, but correlated sequences reveal what actually happened.
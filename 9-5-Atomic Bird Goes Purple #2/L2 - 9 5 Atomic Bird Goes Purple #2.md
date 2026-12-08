# L2 - 9.5. Atomic Bird Goes Purple #2

### **Task 1 - Introduction**

| **Task** | **Base Tactics** | **Reference Techniques** | **Implemented Actions** |
| --- | --- | --- | --- |
| **#2** | • TA003: Persistence
• TA004: Privilege Escalation
• TA005: Defense Evasion
• TA006: Credential Access | • T1036.004
• T1552.001
• T1078.003 | • Cleartext Data Search
• Account Creation |
| **#3** | • TA003: Persistence
• TA004: Privilege Escalation
• TA007: Discovery
• TA009: Collection
• TA0040: Impact | • T1012
• T1112
• T1491
• T1543.003 | • Service Creation
• Defacement
• Filetype Modification
• Planting Reverse Shell in Registry |

### Task 2 - In-Between - Discover and Hide

| **Reference Techniques** | Given atomic tests are inspired by the following techniques.
• T1552.001 Unsecured Credentials: Credentials In Files
• T1078.003 Valid Accounts: Local Accounts |
| --- | --- |
| **Storyline** | Purple Team aims to simulate discovering credentials in cleartext files and creating local accounts with a masquerading/typosquatting mindset. As a team member, your task is to discover the cleartext credentials, create accounts with given custom atomics and evaluate the generated artefacts. |
| **Objective** | Experiencing the potential impacts and artefacts of storing cleartext data, unprotected credentials and decoy accounts. |

The planned tests for this case are listed below.

```markdown
T0002-1 TASK-2.1 Search cleartext data
T0002-2 TASK-2.2 Create clone/decoy account
```

**Note:** You can revert the system modification and file change activities by using the cleanup command of the executed technique!

**Answer the questions below**

> Execute test T0002-1 and open the document created on the Desktop. Which PowerShell library file is detected?
> 

YamlDotNet.xml (After executing the Atomic Test, a TXT file was created on the desktop)

![image.png](L2%20-%209%205%20Atomic%20Bird%20Goes%20Purple%20#2/image.png)

Now go to the atomics path and update the executed script to include all "bak" files. What is the code snippet that needs to be added to the code? ,*.bak

(Went through the path that was written in the downloaded file) 

> Run the cleanup command for the test T0002-1 and re-execute the test. Open the output file, and investigate the detected files. What is the secret key?
> 

L1LAFLHQ5peGsjh7Pee8wHFY1SBQHe85A1HZhVrK47Yf6cqmH3n8 (After cleaning up the logs, I ran Invoke-AtomicTest again and got a new TXT file. )

![image.png](L2%20-%209%205%20Atomic%20Bird%20Goes%20Purple%20#2/image%201.png)

> Execute test T0002-2 and investigate logs. What is the new account name? Adminstrator
> 

![image.png](L2%20-%209%205%20Atomic%20Bird%20Goes%20Purple%20#2/image%202.png)

### Task 3 - Manipulate, Deface, Persistence

| **Reference Techniques** | Given atomic tests are inspired by the following techniques.
• T1491 Internal Defacement
• T1112 Modify Registry
• T1543.003 Create or Modify System Process: Windows Service
• T1012 Query Registry |
| --- | --- |
| **Storyline** | Purple Team aims to simulate creating custom services, manipulating file extensions, modifying the registry keys, and creating custom registry keys. As a team member, your task is to discover the cleartext credentials, create accounts with given custom atomics and evaluate the generated artefacts. |
| **Objective** | Experiencing the potential impacts and artefacts of creating services, file and registry modifications. |

The planned tests for this case are listed below.

```markdown
T0003-1 TASK-3.1 Internal service creation
T0003-2 TASK-3.2 Defacement with registry
T0003-3 TASK-3.3 File changes like a ransom
T0003-4 TASK-3.4 Planting reverse shell command in the registry
```

**Note:** You can revert the system modification and file change activities by using the cleanup command of the executed technique!

**Answer the questions below**

> Execute test **T0003-1**.What is the name of the created service? thm-registered-service
> 

![image.png](L2%20-%209%205%20Atomic%20Bird%20Goes%20Purple%20#2/image%203.png)

> Which image is used to set the registry value for the created service?
> 

*C:\Windows\system32\services.exe*

> Execute test **T0003-2**. What is the ransom note?
> 

THM*{THM_Offline_Index_Emulation}*

![image.png](L2%20-%209%205%20Atomic%20Bird%20Goes%20Purple%20#2/image%204.png)

> Execute test T0003-3. What is the updated file extension?
> 

 *.thm-jhn* 

> Execute test T0003-4. What is the assigned value of the malicious registry value?
> 

![image.png](L2%20-%209%205%20Atomic%20Bird%20Goes%20Purple%20#2/image%205.png)

### Task 4 - Conclusion

In this room, we covered the implementation of custom atomic tests and detection for Purple Team, Threat Emulation and Detection Engineering exercises.
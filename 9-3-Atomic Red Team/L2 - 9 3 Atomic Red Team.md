# L2 - 9.3. Atomic Red Team

### Task 1 - Introduction

*How do threat actors execute initial payloads? What typical commands are performed by threat actors once a persistent connection is established in the network? What does it look like in our environment?*

### Task 2 - Atomic Red Team

It is an open-source project that provides a framework for performing security testing and threat emulation. It consists of tools and techniques that can be used to simulate various types of attacks and security threats, such as malware, phishing attacks, and network compromise. The Atomic Red Team aims to help security professionals assess the effectiveness of their organization's security controls and incident response processes and identify areas for improvement.

The Atomic Red Team framework is designed to be modular and flexible, allowing security professionals to select the tactics and techniques most relevant to their testing needs. It is intended to be used with other tools and frameworks, such as the MITRE ATT&CK framework, which provides a comprehensive overview of common tactics and techniques threat actors use.

**Supported Platforms**

| Platform Type | Platforms Supported |
| --- | --- |
| Operating System | Windows, Linux, macOS |
| Cloud Infrastructure | AWS, Azure, GCP |
| Cloud Services | Office 365, Google Workspaces, Azure AD |
| Others | Containers (Kubernetes) |

**Understanding How Emulation Works:** Atomic Red Team emulates commands that mimic threat activity using **Executors**. Below is the list of available executors.

| Executor | Operating System | Notes |
| --- | --- | --- |
| sh or bash - `/bin/sh or /bin/bash` | Linux, macOS | Commands executed by this Executor are usually Unix tools used by threat actors for malicious intent. |
| Command Prompt - `cmd.exe` | Windows | Commands executed by this Executor are usually Windows Built-in or Third-party binaries used by threat actors for malicious intent. |
| PowerShell - `powershell.exe` | Windows | Emulated commands by this Executor are commonly known malicious PowerShell modules that threat actors abuse. |
| Manual | N/A | The details given in this type are typically written as steps needed to be executed to emulate a threat, such as when GUI steps are involved that cannot be automated. |

Atomics refers to different testing techniques based on the MITRE ATT&CK Framework. Each works as a standalone testing mock-up that Security Analysts can use to emulate a specific Technique, such as **OS Credential Dumping: LSASS Memory**, for a quick example. Each Atomic typically contain two files, both of which are named by their MITRE ATT&CK Technique ID:

T1003.001 - OS Credential Dumping: LSASS Memory

```bash
user@ATOMIC$ ls -lh T1003.001/
-rw-r--r--   1 user  user       300B Jan 4 22:57 T1003.001.md
-rw-r--r--   1 user  user       500B Jan 4 22:58 T1003.001.yaml
```

- **Markdown File (.md)** - Contains all the information about the technique, the supported platform, Executor, GUID, and commands to be executed.
- **YAML File (.yaml)** - Configuration used by frameworks, such as Invoke-Atomic and Atomic-Operator, to do the exact emulation of the technique

The Markdown file is written to be self-explanatory, so let's dive deep into the configuration files used to emulate commands. *There are 12 atomic tests for T1003.001, but we will present only one test below for brevity.*

**Atomic YAML File Breakdown**

The first few fields are already given based on their field names:

- **attack_technique** - MITRE ATT&CK Technique ID, which also signifies the file's name.
- **display_name** - The technique name, similar to how it is presented as a MITRE Technique.
- **atomic_tests** - List of atomic tests, which details how every test is executed.

T1003.001 -OSCredential Dumping: LSASS Memory

```bash
user@ATOMIC$ cat T1003.001/T1003.001.yaml

attack_technique: T1003.001
display_name: "OS Credential Dumping: LSASS Memory"
atomic_tests:
...
```

The following section details the contents of a single Atomic Test under the list of **atomic_tests** field:

- **name** Short snippet that describes how it tests the technique.
- **auto_generated_guid**  Unique identifier of the specific test.
- **description**  A ****longer form of the test details and can be written in a multi-line format.
- **supported_platforms** On what platform will the technique be executed (on a Windows machine in this case)
- **input_arguments**  Required ****values ****during the execution, resorts to the default value if nothing is supplied.

T1003.001 -OSCredential Dumping: LSASS Memory

```bash
...
- name: Dump LSASS.exe Memory using ProcDump
  auto_generated_guid: 0be2230c-9ab3-4ac2-8826-3199b9a0ebf8
  description: |
    The memory of lsass.exe is often dumped for offline credential theft attacks. This can be achieved with Sysinternals
    ProcDump.

    Upon successful execution, you should see the following file created c:\windows\temp\lsass_dump.dmp.

    If you see a message saying "procdump.exe is not recognized as an internal or external command", try using the  get-prereq_commands to download and install the ProcDump tool first.
  supported_platforms:
  - windows
  input_arguments:
    output_file:
      description: Path where resulting dump should be placed
      type: Path
      default: C:\Windows\Temp\lsass_dump.dmp
    procdump_exe:
      description: Path of Procdump executable
      type: Path
      default: PathToAtomicsFolder\T1003.001\bin\procdump.exe
```

To conclude with the contents of an Atomic test, details about **dependencies** and **executors** are as follows:

- **dependency_executor_name** - Option on how the prerequisites will be validated. The possible values for this field are similar to the **Executor** field.
- **dependencies**
    - **prereq_command**  Commands to check if the requirements for running this test are met. The conditions for the "command_prompt" Executor are not satisfied if any command returns a non-zero exit code. For the "Powershell" Executor, all commands are run as a script block, and the script block must return 0 for success.
    - **get_prereq_command** Commands to meet this prerequisite or a message describing how to meet this requirement.
- **executor**
    - **name -** Name **of the** Executor; similar to what has been discussed above.
    - **command** - Exact command to emulate the technique.
    - **cleanup_command**  Commands **for** cleaning up the previous atomic test, such as deletion of files or reverting modified configurations.
    - **elevation_required**  A ****boolean value that dictates if an admin privilege is required.

T1003.001 - OS Credential Dumping: LSASS Memory

```bash
...
  dependency_executor_name: powershell
  dependencies:
  - description: |
      ProcDump tool from Sysinternals must exist on disk at specified location (#{procdump_exe})
    prereq_command: |
      if (Test-Path #{procdump_exe}) {exit 0} else {exit 1}
    get_prereq_command: |
      [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
      Invoke-WebRequest "https://download.sysinternals.com/files/Procdump.zip" -OutFile "$env:TEMP\Procdump.zip"
      Expand-Archive $env:TEMP\Procdump.zip $env:TEMP\Procdump -Force
      New-Item -ItemType Directory (Split-Path #{procdump_exe}) -Force | Out-Null
      Copy-Item $env:TEMP\Procdump\Procdump.exe #{procdump_exe} -Force
  executor:
    name: command_prompt
    command: |
      #{procdump_exe} -accepteula -ma lsass.exe #{output_file}
    cleanup_command: |
      del "#{output_file}" >nul 2> nul
    elevation_required: true
```

Before concluding this section, it is essential to highlight the **cleanup** feature of Atomics. But why is cleanup significant in threat emulation?

- First and foremost, it helps to ensure that the tested system returns to its original state after completing the emulation.
- Next, writing cleanup scripts help in minimizing the risk of accidental damage to the system since it serves as an additional verification of the execution. You understand the impact more as you write the reverse of the emulation.
- Lastly, it helps to maintain the  of the system being tested. Tools left after emulation exercises could be abused by potential threat actors.
    
    integrity
    

**Answer the questions below**

> What type of executor is used for actions that cannot be automated? manual
> 

> What is the field in an Atomic YAML file populated by a unique identifier to isolate a specific Atomic? auto_generated_guid
> 

> What is the field in an Atomic YAML file populated by commands for deleting files used for emulation or reverting modified configurations? cleanup_command
> 

### Task 3 - Invoke-AtomicRedTeam

The main goal of the Atomic Red Team Framework is to ease the threat emulation process. Hence, tools such as **Invoke-AtomicTest** were created to utilise the automation and execution of Atomics. Let's start playing with these tools by emulating different attack patterns.

[Invoke-AtomicRedTeam(opens in new tab)](https://github.com/redcanaryco/invoke-atomicredteam/wiki) is a PowerShell module created by the same author (Red Canary) that allows Security Analysts to run simulations defined by Atomics. To avoid confusion, the primary cmdlet used in this module is `Invoke-AtomicTest` and not `Invoke-AtomicRedTeam`.

**Listing Atomic Techniques:**

Administrator: Windows PowerShell

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1127 -ShowDetailsBrief
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

T1127-1 Lolbin Jsc.exe compile javascript to exe
T1127-2 Lolbin Jsc.exe compile javascript to dll
```

The output shows that **ShowDetailsBrief** lists the available tests in the specified Atomic and its corresponding Atomic Test number.

Administrator: WindowsPowerShell

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1127 -ShowDetails
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

[********BEGIN TEST*******]
Technique: Trusted Developer Utilities Proxy Execution T1127
Atomic Test Name: Lolbin Jsc.exe compile javascript to exe
Atomic Test Number: 1
Atomic Test GUID: 1ec1c269-d6bd-49e7-b71b-a461f7fa7bc8
Description: Use jsc.exe to compile javascript code stored in scriptfile.js and output scriptfile.exe. https://lolbas-pr
oject.github.io/lolbas/Binaries/Jsc/ https://www.phpied.com/make-your-javascript-a-windows-exe/

Attack Commands:
Executor: command_prompt
ElevationRequired: False
Command:
copy #{filename} %TEMP%\hello.js
#{jscpath}\#{jscname} %TEMP%\hello.js
Command (with inputs):
copy C:\Tools\AtomicRedTeam\atomics\T1127\src\hello.js %TEMP%\hello.js
C:\Windows\Microsoft.NET\Framework\v4.0.30319\jsc.exe %TEMP%\hello.js

Cleanup Commands:
Command:
del %TEMP%\hello.js
del %TEMP%\hello.exe
---- Dependencies section is redacted, and will be discussed in the next section ---
```

The output above shows that the ShowDetails parameter is the verbose version of ShowDetailsBrief, which only provides the list of tests inside the Atomic T1127. 

**Preparing Atomic Prerequisites**

Administrator: Windows PowerShell

```bash
Dependencies:
Description: JavaScript code file must exist on disk at specified location (C:\Tools\AtomicRedTeam\atomics\T1127\src\hel
lo.js)
Check Prereq Command:
if (Test-Path #{filename}) {exit 0} else {exit 1}
Check Prereq Command (with inputs):
if (Test-Path C:\Tools\AtomicRedTeam\atomics\T1127\src\hello.js) {exit 0} else {exit 1}
Get Prereq Command:
New-Item -Type Directory (split-path #{filename}) -ErrorAction ignore | Out-Null
Invoke-WebRequest "https://github.com/redcanaryco/atomic-red-team/raw/master/atomics/T1127/src/hello.js" -OutFile "#{fil
ename}"
Get Prereq Command (with inputs):
New-Item -Type Directory (split-path C:\Tools\AtomicRedTeam\atomics\T1127\src\hello.js) -ErrorAction ignore | Out-Null
Invoke-WebRequest "https://github.com/redcanaryco/atomic-red-team/raw/master/atomics/T1127/src/hello.js" -OutFile "C:\To
ols\AtomicRedTeam\atomics\T1127\src\hello.js"
[!!!!!!!!END TEST!!!!!!!]
```

It is crucial to verify if the dependencies are met before executing the tests, and this can be done by using the **CheckPrereqs** parameter. In the case of  **Atomic T1127-1**, the file from **C:\Tools\AtomicRedTeam\atomics\T1127\src\hello.js** should exist.

Administrator: WindowsPowerShell

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1127 -CheckPrereqs
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

CheckPrereq's for: T1127-1 Lolbin Jsc.exe compile javascript to exe
Prerequisites met: T1127-1 Lolbin Jsc.exe compile javascript to exe
CheckPrereq's for: T1127-2 Lolbin Jsc.exe compile javascript to dll
Prerequisites met: T1127-2 Lolbin Jsc.exe compile javascript to dll
```

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1127 -GetPrereqs
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

GetPrereq's for: T1127-1 Lolbin Jsc.exe compile javascript to exe
Attempting to satisfy prereq: JavaScript code file must exist on disk at specified location (C:\Tools\AtomicRedTeam\atomics\T1127\src\hello.js)
Prereq already met: JavaScript code file must exist on disk at specified location (C:\Tools\AtomicRedTeam\atomics\T1127\src\hello.js)
GetPrereq's for: T1127-2 Lolbin Jsc.exe compile javascript to dll
Attempting to satisfy prereq: JavaScript code file must exist on disk at specified location (C:\Tools\AtomicRedTeam\atomics\T1127\src\LibHello.js)
Prereq already met: JavaScript code file must exist on disk at specified location (C:\Tools\AtomicRedTeam\atomics\T1127\src\LibHello.js)
```

There are multiple ways to execute the Atomic tests, which will be detailed below.

| Parameter | Example | Details |
| --- | --- | --- |
| TestNumbers | `Invoke-AtomicTest T1127 -TestNumbers 1,2` | Executes tests based on the Atomic test number |
| TestNames | `Invoke-AtomicTest T1127 -TestNames "Lolbin Jsc.exe compile javascript to dll"` | Executes tests based on the Atomic test names |
| TestGuids | `Invoke-AtomicTest T1127 -TestGuids 3fc9fea2-871d-414d-8ef6-02e85e322b80` | Executes tests based on the test GUID |
| N/A | `Invoke-AtomicTest T1127` | Executes all tests under Atomic T1127 |
| N/A | `Invoke-AtomicTest T1127-2` | Executes Atomic Test #2 of T1127 |

**Answer the questions below**

Checked if atomic test works: 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image.png)

> **How many atomic tests are under Atomic T1110.001 that are supported on Windows hosts? 4**
> 

Invoke-AtomicTest T1110.001 -ShowDetailsBrief

> What is the Atomic name of the second test under Atomic T1218.005?
> 

Invoke-AtomicTest T1218.005 -ShowDetailsBrief

Mshta executes VBScript to execute malicious command

> How many prerequisites are not met for Atomic T1003? 4
> 

Invoke-AtomicTest T1003 -CheckPrereqs

4 prereqs are not met

> What is the parameter used to execute the specific Atomic test via GUID?
> 

| TestGuids | `Invoke-AtomicTest T1127 -TestGuids 3fc9fea2-871d-414d-8ef6-02e85e322b80` |
| --- | --- |

> What is the name of the scheduled task created after executing the 2nd test of Atomic T1053.005? spawn
> 

Invoke-AtomicTest T1053.005 -ShowDetailsBrief

(then) Invoke-AtomicTest T1053.005 -TestNumbers 2

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%201.png)

> What is the registry key modified after executing the 2nd test of Atomic T1547.001?
> 

Invoke-AtomicTest T1547.001 -ShowDetailsBrief

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%202.png)

Invoke-AtomicTest T1547.001 -ShowDetails

HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001\Depend

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%203.png)

then cleanup 

Invoke-AtomicTest T1547.001 -TestNumbers 2 -Cleanup

### Task 4 - Revisiting MITRE ATT&CK

**Import-Module "C:\Tools\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force**

**$PSDefaultParameterValues = @{"Invoke-AtomicTest:PathToAtomicsFolder"="C:\Tools\AtomicRedTeam\atomics"}**

Based on the previous tasks, it was highlighted that the Atomic Red Team framework is heavily tied-up with MITRE ATT&CK. One clear connection is that every Atomic is written for a specific MITRE Technique, with the files of every Atomic named as its corresponding MITRE Technique ID. In addition, an excerpt from [atomicredteam.io(opens in new tab)](https://atomicredteam.io/atomics/#collection) shows the available Tactics and Atomics under it, the Collection tactic in this case.

![Atomic Sample](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/18d6bf557683dd39a91c09fe0c95187b.png)

This correlation shows us that to maximise the Atomic Red Team framework's usage, we need to utilise our knowledge in MITRE ATT&CK Framework. Let's play again with the ATT&CK Navigator, one of the tools introduced in the [Threat Modeling room](https://tryhackme.com/room/threatmodelling).

**ATT&CK Navigator**

**Incorporating ATT&CK Navigator into Atomic Red Team**

Choosing what Atomic to pick might be overwhelming; thus, we need to have a sense of direction when doing threat emulation. By utilising ATT&CK Navigator, we can dump the TTPs used by known APTs or cybercriminal groups and emulate their Atomics.

To start, create a new layer in the ATT&CK Navigator and choose **Enterprise**.

![Navigator Step 1](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/543337cf8e5ef39994cd087898ef46f0.png)

Then use the search functionality and navigate to the threat groups section. Let's select admin@338 as our interest group by clicking the select button. This action sets the techniques attributed to the **admin@338** group.

![Navigator Step 2](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/77c01f4a400d2caa8370c6a4163e11d2.png)

Next, close the search sidebar by re-clicking the search icon, click the score button in the upper-right corner and put one (1) as its score. This action highlights all selected techniques, which eases out the readability of the matrix.

![Navigator Step 3](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/482fb905c28fab69fb84aa079cf0b9fa.png)

Lastly, let's sort out the techniques per column to place the scored technique in the topmost position. Click the filter button until it is set to **sorting by score descending**, and eventually click the **expand sub-techniques** button to display all highlighted techniques and sub-techniques.

![Navigator Step 4](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/3ad5dde217f469a8f381d49caad2abb9.png)

Our steps should reflect all techniques we want to emulate from our selected threat group.

**Emulation of Admin@338 Group**

The following action is to list all techniques highlighted from the ATT&CK Navigator. It is essential to take note of the Tactic, Technique and its corresponding Technique ID, as every Atomic is named with the Technique ID. You may hover the mouse icon in the techniques to see the technique ID. Below is the summarised results we got from ATT&CK Navigator.

| Tactic | Technique ID | Technique |
| --- | --- | --- |
| Initial Access | T1566.001 | Spearphishing Attachment |
| Execution | T1203 | Exploitation for Client Execution |
| Execution | T1059.003 | Command and Scripting Interpreter: Windows Command Shell |
| Discovery | T1083 | File and Directory Discovery |
| Discovery | T1082 | System Information Discovery |
| Discovery | T1016 | System Network Configuration Discovery |
| Discovery | T1049 | System Network Connections Discovery |
| Discovery | T1007 | System Service Discovery |
| Discovery | T1087.001 | Account Discovery: Local Account |

We have extracted nine (9) out of all the techniques in MITRE ATT&CK. The next thing we need to do is to determine if an Atomic exists for these techniques.

Administrator: WindowsPowerShell

```bash
PS C:\Users\Administrator>ls C:\Tools\AtomicRedTeam\atomics | Where-Object Name -Match "T1566.001|T1203|T1059.003|T1083|T1082|T1016|T1049|T1007|T1087.001"

    Directory: C:\Tools\AtomicRedTeam\atomics

Mode                LastWriteTime         Length Name
----                -------------         ------ ----
d-----         1/3/2023   5:20 PM                T1007
d-----         1/3/2023   5:20 PM                T1016
d-----         1/3/2023   5:20 PM                T1049
d-----         1/3/2023   5:20 PM                T1059.003
d-----         1/3/2023   5:20 PM                T1082
d-----         1/3/2023   5:20 PM                T1083
d-----         1/3/2023   5:20 PM                T1087.001
d-----         1/3/2023   5:21 PM                T1566.001
```

Eight out of nine techniques are available to be emulated. Before executing the tests, we must verify each technique and list all known tests for each Atomic.

Given the number of tests for each Atomic, as shown above, we will only select one for brevity. Let's also focus on the tests that have met the prerequisites.

- **T1059.003-3** - Suspicious Execution via Windows Command Shell
- **T1083-1** - File and Directory Discovery (cmd.exe)
- **T1082-6** - Hostname Discovery (Windows)
- **T1016-1** - System Network Configuration Discovery on Windows
- **T1049-1** - System Network Connections Discovery
- **T1007-2 -** System Service Discovery - net.exe
- **T1087.001-9** - Enumerate all accounts via PowerShell (Local)
- **T1566.001-1 -** Download Macro-Enabled Phishing Attachment

**Answer the questions below**

> Using the ATT&CK Navigator, how many techniques are attributed to admin@338?
> 

 navigate mitre 9

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%204.png)

> Using the mapping provided by the ATT&CK Navigator, what is the Technique ID of the phishing technique used by the threat group? Given the list up T1566.001
> 

**T1007-2 -** System Service Discovery - net.exe

**T1087.001-9** - Enumerate all accounts via PowerShell (Local)

**T1566.001-1 -** Download Macro-Enabled Phishing Attachment

> How many Atomic tests on Atomic T1083 are supported on Windows hosts? 4
> 

```jsx
PS C:\Users\Administrator> Invoke-AtomicTest T1083 -ShowDetailsBrief
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics
```

T1083-1 File and Directory Discovery (cmd.exe)
T1083-2 File and Directory Discovery (PowerShell)
T1083-5 Simulating MAZE Directory Enumeration
T1083-6 Launch DirLister Executable

> What file should exist to satisfy the prerequisite of Atomic Test T1049-4? Sharpview.exe
> 

 ‘T1049’ | ForEach-Object {echo "Enumerating $_"; Invoke-AtomicTest $_ -Check Prereqs }

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%205.png)

> What is the echoed string upon executing Atomic Test T1059.003-3? Hello, from CMD!
> 

 Invoke-AtomicTest T1059.003-3 -ShowDetails 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%206.png)

> What is the hostname of the machine based on Atomic Test T1082-6? ATOMIC
> 

 Invoke-AtomicTest T1082-6 -ShowDetails 

 Invoke-AtomicTest T1082-6

Invoke-AtomicTest T1082-6 -Cleanup

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%207.png)

> How many accounts are disabled based on Atomic Test T1087.001-9?
> 

 Invoke-AtomicTest T1087.001-9 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%208.png)

### Task 5 - Emulation to Detection

The benefits of threat emulation in detection engineering.

**Observing Telemetry:**The easiest way to understand different TTPs is to see them first-hand. For this section, let's use the tests from Atomic T1547.001, which is all about Boot or Logon Autostart Execution: Registry Run Keys / Startup FolderPermalink.

Administrator: WindowsPowerShell

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1547.001 -CheckPrereqs
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

CheckPrereq's for: T1547.001-1 Reg Key Run
Prerequisites met: T1547.001-1 Reg Key Run
CheckPrereq's for: T1547.001-2 Reg Key RunOnce
Prerequisites met: T1547.001-2 Reg Key RunOnce
CheckPrereq's for: T1547.001-3 PowerShell Registry RunOnce
Prerequisites met: T1547.001-3 PowerShell Registry RunOnce
CheckPrereq's for: T1547.001-4 Suspicious vbs file run from startup Folder
Prerequisites met: T1547.001-4 Suspicious vbs file run from startup Folder
CheckPrereq's for: T1547.001-5 Suspicious jse file run from startup Folder
Prerequisites met: T1547.001-5 Suspicious jse file run from startup Folder
CheckPrereq's for: T1547.001-6 Suspicious bat file run from startup Folder
Prerequisites met: T1547.001-6 Suspicious bat file run from startup Folder
CheckPrereq's for: T1547.001-7 Add Executable Shortcut Link to User Startup 
 
```

There are sixteen available tests for this Atomic, and all have prerequisites met. All of the tests can be executed without any problems.

**Sysmon:** For this task, we will view logs generated by Atomics through Sysmon. Let's fire up the Event Viewer and navigate to `Applications and Services > Microsoft > Windows > Sysmon`. Once done, clear the existing records and start executing the first test.

Administrator: Windows PowerShell

```bash
PS C:\Users\Administrator> Invoke-AtomicTestT1547.001 -TestNumbers 1
PathToAtomicsFolder = C: \Tools\AtomicRedTeam\atomics

Executing test: T1547.001-1 Reg Key Run
The operation completed successfully
Done executing test: T1547.001-1 Reg Key Run
```

Refresh the Event Viewer to view the latest updates, and always clear the logs before executing the next Atomic test.

![Sysmon logs](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/ff9645707cc330a2ecaeb18794b82f4d.png)

Note: Log clearing will only be practical if the emulation is done in a test environment. You may not have the luxury of clearing the logs in a production setup. This may require an additional understanding of the Atomic breakdown before executing it to know what logs are expected to appear.

Upon completing Atomic Test **T1547.001-1**, it generated five records. We can ignore the first two logs as it is part of **Invoke-AtomicTest**'s execution; hence we can overlook the execution of the following binaries with PowerShell being its parent process throughout this task:

- whoami.exe
- hostname.exe

![Event Viewer 2](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/98f70d46808f8b908ba2f03aa19de302.png)

![Event Viewer 3](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/efafdff857ba9f6a8293b3651d35d45a.png)

Ignoring the first two entries, we are left with three logs generated by the emulated Atomic test. The following three entries are Process Create events (Sysmon Event ID 1) and a single Registry Value Set event (Sysmon Event ID 13).

**Process Create Logs**

![Event Viewer 4](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/4d0bfe65e7dff32fd9d8a5ccbe1f0fb8.png)

![Event Viewer 5](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/ab9fe9df185fce84777b21a79d36fc50.png)

**Registry Value Set Log**

![Event Viewer 6](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/20f3a410819c76c02924ae192beabbf6.png)

Based on the images above, we can summarise the events generated by Atomic test T1547.001-1 with the following information:

- The test generated three significant events: two Process Create events and one Registry Value Set event.
- The two Process Create events are caused by the execution of the **reg.exe** binary via the **cmd.exe** **/c** parameter.
- For this type of attack, ****the **reg.exe** binary is being utilised by threat actors to modify the registry key **\SOFTWARE\Microsoft\Windows\CurrentVersion\Run**.
- Lastly, the Registry Value points to a malicious binary (**C:\Path\AtomicRedTeam.exe)**, which indicates that the binary will be executed during user logon.

**Aurora EDR**

 Aurora is a Windows endpoint agent that uses Sigma rules and Indicators of Compromise (IOCs) to detect threat patterns on local event streams using Event Tracing for Windows (ETW). It is easy to correlate our previous learnings because Sigma rules are associated with the MITRE ATT&CK framework. To run Aurora, open a PowerShell window. Then navigate to **C:\Tools\Aurora** and execute **aurora-agent-64.exe**.

Administrator: C:\Windows\System32\cmd.exe

```bash
C:\Users\Administrator>cd C:\Tools\Aurora
C:\Tools\Aurora> .\aurora-agent-64.exe
```

Wait for the message that states **Aurora Agent started** before going back to the execution of Atomic Test **T1547.001-2**. Once the tool has successfully loaded, proceed to the next Atomic Test.

Administrator: Windows PowerShell

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1547.001 -TestNumbers 2
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

Executing test: T1547.001-2 Reg Key RunOnce
The operation completed successfully.
Done executing test: T1547.001-2 Reg Key RunOnce
```

After execution, you may observe that the window running Aurora EDR has generated several detections related to

**Registry Modification**

**Note: You may ignore the detection of whoami.exe, as shown in the first two detection logs.**

![Aurora 1](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/bd2cef472ccda348ec096a8c588c8ee5.png)

![Aurora 2](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/06cedc23c6e7efcedc3c01740d59b5b0.png)

The results summarise the following information:

- Sigma Rule Title, Description, and Notable False Positives
- Sigma match strings used
- Execution details such as Process Names, Command-line parameters and Hashes

The execution above is an excellent example of testing deployed rules by utilising the Atomic Red Team for threat emulation. Moving forward, you may use the methodology gained from this task to test and improve your existing detection rules.

**Answer the questions below**

> How many Sysmon events are generated after executing Atomic Test T1547.001-4?
> 

 Open eventviewr , clear existing records, 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%209.png)

Then go power shell run the command below

Invoke-AtomicTest T1547.001-4 (dont forget to cleanup )

Then refresh logs  14

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2010.png)

> Based on the same events from Q1, what is the file name created by the test?
> 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2011.png)

 vbsstartup.vbs

> Based on the Registry Value Set event generated after executing Atomic Test T1547.001-13, what is the value of the TargetObject field?
> 

**HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\atomictest**

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2012.png)

> Excluding the WHOAMI detection, what is the title of the first rule triggered on Aurora EDR after executing Atomic Test T1547.001-7?
> 

launch aurora

PS C:\Users\Administrator> cd C:\Tools\Aurora
PS C:\Tools\Aurora> dir

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2013.png)

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2014.png)

PowerShell Writing Startup Shortcuts

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2015.png)

> Excluding the WHOAMI detection, what is the title of the first rule triggered on Aurora EDR after executing Atomic Test T1547.001-8?
> 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2016.png)

Registry Persistence Mechanisms in Recycle Bin

### Task 6 - Customising Atomic Red Team

In some cases, the Atomic Red Team cannot cater to the organisation's needs, such as emulating MITRE techniques that do not have a corresponding Atomic or tailoring a specific use case that only fits within a particular infrastructure or configuration setup. With that in mind, we need to be capable of creating custom Atomic tests and maximising tests via custom arguments.

**Custom Input Arguments**

T1136.001 - Create Account: Local Account

```bash
user@ATOMIC$ cat T1136.001/T1136.001.yaml
...
  input_arguments:
    username:
      description: Username of the user to create
      type: String
      default: T1136.001_CMD
    password:
      description: Password of the user to create
      type: String
      default: T1136.001_CMD!
...
```

Using T1136.001 as an example, you may observe that the snippet above showcases two input names with the following information:

| Input Name | Input Definition |
| --- | --- |
| username | • This input argument is described as the "Username of the user to create"
• The username input type is **String**
• The value defaults to **T1136.001_CMD** |
| password | • This input argument is described as the "Password of the user to create"
• The username input type is **String**
• The value defaults to **T1136.001_CMD!** |

Executing this Atomic test will create a user named T1136.001_CMD, having T1136.001_CMD! as its password. We can test this out and verify it manually by executing Atomic Test #3 of T1136.001.

powershell.exe

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1136.001 -TestNumbers 3
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

Executing test: T1136.001-3 Create a new user in a command prompt
The password does not meet the password policy requirements. Check the minimum password length, password complexity and password history requirements.
More help is available by typing NET HELPMSG 2245.
Done executing test: T1136.001-3 Create a new user in a command prompt
```

powershell.exe

```bash
PS C:\Users\Administrator> net user

User accounts for \\ATOMIC

-------------------------------------------------------------------------------
Administrator            DefaultAccount           Guest
WDAGUtilityAccount
The command completed successfully.
```

Based on the output of the Atomic test and the `net user` command,  the user was not created successfully due to the existing password policy requirement. We can try customising the input arguments and replacing the password to satisfy the policy. For this, we can either use one of these two parameters:

- **PromptForInputArgs** set the values of the input arguments interactively

powershell.exe

```bash
PS C:\Users\Administrator> Invoke-AtomicTest T1136.001 -TestNumbers 3 -PromptForInputArgs
```

- **InputArgs** - pass a hashtable that contains the key-value pair of input arguments and its values

powershell.exe

```bash
PS C:\Users\Administrator> $customArgs = @{ "username" = "THM_Atomic"; "password" = "p@ssw0rd" }
PS C:\Users\Administrator> Invoke-AtomicTest T1136.001 -TestNumbers 3 -InputArgs $customArgs
PathToAtomicsFolder = C:\Tools\AtomicRedTeam\atomics

Executing test: T1136.001-3 Create a new user in a command prompt
The command completed successfully.
Done executing test: T1136.001-3 Create a new user in a command prompt
```

The execution of the following commands below resulted in a new user named **THM_Atomic**.

The result can then be verified by checking the local users via **net.exe**. The user **THM_Atomic** was successfully created, as shown in the output below.

powershell.exe

```bash
PS C:\Users\Administrator> net user

User accounts for \\ATOMIC

-------------------------------------------------------------------------------
Administrator            DefaultAccount           Guest
THM_Atomic               WDAGUtilityAccount
The command completed successfully.
```

**Creating New Atomic Tests**

The Invoke-AtomicRedTeam module also has a functionality that eases up the creation of Atomic Tests, and it is named the Atomic GUI. The Atomic GUI is a web-based form that users can fill out to generate the YAML definition of Atomic Tests. The result of this tool can then be inserted into the appropriate Atomic technique.To start the web application, execute **Start-AtomicGUI** via PowerShell.

powershell.exe

```bash
PS C:\Users\Administrator> Start-AtomicGui
Stopped all AtomicGUI Dashboards

Name      Port Running DashboardService
----      ---- ------- ----------------
AtomicGUI 8487    True UniversalDashboard.Services.DashboardService
```

![Atomic GUI 1](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/57ab25271e628d707672a7f96a3842a9.png)

You may observe that all the values needed for a test can be quickly filled out, like:

- Atomic Test Name and Definition
- Supported Platforms
- Attack Commands, Command Executor, Required Elevation and Cleanup Commands
- Custom input arguments
- Prerequisites and their Executor

![Atomic GUI 2](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/da7561c12b05fccef734c589f36d762a.png)

After writing the values, you can generate the output by clicking **GENERATE TEST DEFINITION**. This results in a YAML output that can be inserted into any Atomic Techniques needing modification.

![Atomic GUI 3](https://cdn-images.tryhackme.com/user-uploads/5dbea226085ab6182a2ee0f7/room-content/f7f073d8b442be8844656bf5585faa61.png)

 **Note: Add two spaces to align the Atomic Tests in the target Atomic YAML file. You may click the highlighted button above twice to insert the appropriate indentation.

**Answer the questions below**

> What parameter should you use to customise the input arguments interactively?
> 

 **PromptForInputArgs** - set the values of the input arguments interactively

> What parameter should you use in conjunction with InputArgs/PromptForInputArgs to revert the changes made by the test?
> 

 cleanup

> What is the default port used by the Atomic GUI?
> 

 **AtomicGUI 8487    True UniversalDashboard**

### Task 7 - Case Study: Emulating APT37

APT37, also known as Reaper, is a cyber espionage group that has been active since 2012 and is believed to be operating out of North Korea. The group has been known to target a wide range of organisations, including government agencies, defence contractors, and media companies.

You may follow these guidelines, which is a summary of the methodology covered above:

- Start by gathering the techniques attributed to APT37 using ATT&CK Navigator.
- Correlate all existing Atomics with the known techniques the given threat actor uses.
- Emulate all available Atomic Tests and observe the events generated via Event Viewer or Aurora EDR.
- Ensure to execute a cleanup after every test.
- Document and review the results.

**Answer the questions below**

> Using the ATT&CK Navigator, how many techniques are attributed to APT37? 27
> 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2017.png)

> Using the mapping provided by the ATT&CK Navigator, what is the phishing technique used by the threat group?
> 

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2018.png)

> How many techniques attributed to APT37 have an existing Atomic file? 24
> 

 **ls C:\Tools\AtomicRedTeam\atomics | Where-Object Name -Match "T1189|T1059|T1203|T1106|T1055|T1016|T1027|T1120|T1033|T1123|T1105|T1529"**

> Based on the results of Q3, which Atomic has no tests supported on Windows? T1059.006
> 

Choose only Linux (Layer controls in platform)

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2019.png)

> What is the description of the prerequisite needed for Atomic Test T1055-1?
> 

 Invoke-AtomicTest T1055-1 -ShowDetails 

 The 64-bit version of Microsoft Office must be installed

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2020.png)

> How many Atomic tests have met the prerequisites for Atomic T1082? 15
> 

Invoke-AtomicTest T1082 -CheckPrereqs

> What are the three event IDs logged based on the execution of Atomic Test 1547.001-3? Provide the IDs in ascending order (e.g. 1,2,3).
> 

Go to sysmon logs, clear

then run Invoke-AtomicTest 1547.001-3

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2021.png)

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2022.png)

> What command is executed (with default input value) by Atomic Test T1529-1? Do not run without the ShowDetails parameter.
> 

 Invoke-AtomicTest T1529-1

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2023.png)

> What is the value of the TargetFilename inside the File Creation log (Event ID 11) generated by Atomic Test T1106-1?
> 

Invoke-AtomicTest T1106-1

C:\Users\Administrator\AppData\Local\Temp\2\T1106.exe

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2024.png)

> How many events are generated by executing the cleanup actions of Atomic T1105?
> 

 Invoke-AtomicTest T1105

![image.png](L2%20-%209%203%20Atomic%20Red%20Team/image%2025.png)

### Task 8 - Conclusion

Throughout the room, we have tackled the following topics about how Blue Teamers can leverage Atomic Red Team:

- Breakdown of each Atomic, the main component of the Atomic Red Team Framework.
- Tools such as **Invoke-AtomicRedTeam** and **ATT&CK Navigator** to model and execute threat activity.
- Importance of reverting or cleaning up after conducting the tests.
- Logging and Detection Rules review based on the emulation activity.
- Customisation of Atomic tests for the specific needs during testing.
- Case study simulation to emulate the activity of a known threat group.

Threat Emulation Frameworks such as the Atomic Red Team are commonly viewed as a tool only for Red Teamers, yet being knowledgeable about it may aid in learning how threat actors do the job. Knowing how attackers do it simplifies understanding how to defend it.
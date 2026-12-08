# L2 - 13.5. MalDoc Static Analysis

### Task 1 - Introduction

In today's digital age, documents are among the most common ways to share information. They are used for various purposes, including reports, proposals, and contracts. Because of their prevalence, documents are also a common vector for cyber attacks. Malicious actors can use documents to deliver malware, steal sensitive information, or carry out phishing attacks.

Analyzing malicious documents is, therefore, an essential part of any cyber security strategy. Analysts can identify potential threats by analyzing the structure and content of a document and taking steps to mitigate them. This is particularly important today when more businesses rely on digital documents to share and store sensitive information.

### Task 2 - Connecting with the Lab

Before moving forward, start the lab by clicking the `Start Lab Machine` button. The VM opens through the browser-based noVNC console. If the console does not appear at first, refresh the room page after the machine finishes booting and open the in-browser view again.

### Task 3 - Initial Access - Spearphishing Attachment

Malicious documents are one of the primary ways the attackers use to get initial access to a system or break into the network. Many APT groups have found utilizing spearphishing attachments as their Initial access technique.

**Spear phishing** is a highly targeted, personalized social engineering attack designed to deceive a specific individual, team, or organization into handing over credentials, transferring money, or installing malware.

[Spearphishing attachments (opens in new tab)](https://attack.mitre.org/techniques/T1566/001/)are very common cyber attacks targeting specific individuals or organizations through carefully crafted and personalized phishing emails. The attacker aims to trick the recipient into opening a malicious attachment, typically containing malware, ransomware, or other harmful software. By doing so, the attacker gains unauthorized access to the target's system, allowing them to steal sensitive information, compromise systems, or achieve other nefarious goals.

![Shows Spearphishing Attachment](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/aa050a44ce8b19a1c4bdb6bdaf1b52a9.png)

**Advanced Persistent Threats** (APT) are highly organized cybercrime groups or state-sponsored entities known to use spearphishing attacks to infiltrate their targets' systems. APT groups employ spearphishing with attachments as an effective way to bypass security measures and gain a foothold in the target environment. Here are a few examples of APT groups that have used spearphishing attachments in their attacks:

- **APT28 (Fancy Bear):** This Russian state-sponsored group has been responsible for various high-profile cyberattacks, such as the 2016 Democratic National Committee (DNC) hack. APT28 used spearphishing emails with malicious attachments disguised as legitimate files to trick recipients into opening them. Once opened, the malware installed on the victims' computers allowed the attackers to exfiltrate sensitive information.
- **APT34 (OilRig):** APT34 is an Iranian cyber espionage group that has targeted various industries, primarily focusing on the Middle East. One of their tactics includes spearphishing emails with malicious Microsoft Excel attachments. When victims open the attachment, a macro initiates the download and installation of malware, which then establishes a connection with the attackers' command and control servers.
- **APT29 (Cozy Bear):** Another Russian state-sponsored group, APT29, has targeted governments and organizations worldwide. In a high-profile attack against the Norwegian Parliament in 2020, APT29 sent spearphishing emails with malicious attachments to parliament members. The attack resulted in unauthorized access to sensitive data.
- **APT10 (MenuPass Group):** A Chinese cyber espionage group, APT10 has targeted organizations in various sectors, including government, aerospace, and healthcare. They have used spearphishing emails with malicious attachments that appear to be legitimate documents, such as job offers or invoices. When the attachment is opened, the malware contained within it compromises the target's system, allowing APT10 to exfiltrate sensitive data.

**Malware families associated with Malicious documents:** Some of the malware families that are spreading through malicious documents are:

**Emotet:** Emotet is a banking trojan that is often distributed through malicious email attachments, typically in the form of Microsoft Word documents. Once installed, Emotet can steal sensitive information, such as banking credentials and email addresses, and it can also be used to download additional malware.

**Trickbot:** Trickbot is a banking trojan that is often distributed through malicious email attachments and is known for its modular design, which allows attackers to add new functionality to the malware as needed. Trickbot has been used to deliver ransomware, exfiltrate data, and perform other types of malicious activity.

**QakBot:** QakBot is a banking trojan that is often distributed through malicious email attachments and is known for its ability to steal banking credentials and other sensitive information. QakBot is also capable of downloading and executing additional malware and can be used to create backdoors on infected systems.

**Dridex:** Dridex is a banking trojan that is often distributed through malicious email attachments and is known for its ability to steal banking credentials and other sensitive information. Dridex has been active since 2014 and has been one of the most prevalent banking trojans in recent years.

**Locky:** Locky is a ransomware family that is often spread through malicious email attachments, typically in the form of Microsoft Word documents. Once installed, Locky encrypts the victim's files and demands a ransom payment in exchange for the decryption key.

**Zeus:** Zeus is a banking trojan that has been active since 2007 and is often distributed through malicious email attachments. Zeus is known for its ability to steal banking credentials and other sensitive information and has been used in numerous high-profile attacks over the years.

**Petya:** Petya is a ransomware family that is often spread through malicious email attachments and has been active since 2016. Petya is known for its ability to encrypt the victim's entire hard drive, making it much more difficult to recover from than other types of ransomware.

**Answer the questions below**

> From which family does the Locky malware belong to?
> 

 ransomware

> What is the Sub-technique ID assigned to Spearphishing Attachment?
> 

 T1566.001

### Task 4 - Documents and Their Malicious Use

Digital document risks and essential defenses. Caution and software updates prevent document-based attacks. Some of the documents are explained below, along with their malicious usage:

**PDF:** Malicious PDFs via embedded exploits and phishing links. Portable files turned into vectors for credentials theft.

**DOCX:** DOCX malware delivery through malicious macros. Word documents tricking users into enabling dangerous code.

**XLSX:** XLSX code execution using macro exploits. Spreadsheets designed to run unauthorized background commands.

**XML:** XML vulnerability exploitation through code injection. Data transport files used to target application software.

**OneNote:** OneNote abuse for phishing and malware deployment. Note-taking tools disguised to host malicious links.

### Task 5 - PDF Documents - Structure

A PDF (Portable Document Format) file consists of a series of objects that are organized into a specific structure. Understanding the structure of a PDF file is important for analyzing and working with PDF documents. The following is a brief overview of the structure of a PDF file:

- **PDF Header:** The header is the first line in a PDF file containing a file signature and version number. The file signature is a sequence of characters that identifies the file as a PDF. The version number indicates the version of the PDF specification used to create the document.
- **PDF Body:** The body of a PDF file contains a series of objects that are organized in a specific structure. Each object is identified by an object number and generation number, which are used to uniquely identify the object within the document.
- **PDF Cross-reference Table** : The cross-reference table is a table that provides a map of the locations of all the objects in the PDF file. It is used to quickly locate objects within the file.
- **PDF Trailer:** The trailer is the last section in a PDF file and provides information about the document, such as the location of the cross-reference table, the size of the file, and any encryption or security settings.

| **PDF Keyword** | **Actions** |
| --- | --- |
| /JavaScript
/JS | This keyword points to the JavaScript that will run when the document is opened. |
| /Names | File names that will most likely be referred to by the PDF itself. |
| /OpenAction
/AA (Additional Action) | This element's function is to carry out an action, such as running a script. |
| /EmbeddedFile | Shows other files embedded within the PDF file, such as scripts. |
| /URI
/SubmitForm | Links to other URLs on the internet. |
| /Launch | This keyword is used to run embedded scripts within the PDF file itself or run new additional files that have been downloaded by the PDF. |

**Analyzing a simple.pdf Document:** Open the terminal and go to the Desktop. Now, open the simple.pdf document in a notepad using the following command `notepad simple.pdf` . It will open the PDF document in text format, and we will be able to recognize the PDF structure and its components present in the document.

![Open simple.pdf in text-editor](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/9bcb7d9991c6820d227da10731e70026.png)

**Answer the questions below**

> Who is the author of the simple.pdf document? Ben
> 

`notepad simple.pdf`   Opening a PDF file as plain text in Windows Notepad.

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image.png)

### Task 6 - Analyzing a PDF Document

Let's examine the simple.pdf document and get introduced to the toolset that is used to get useful information out of the PDF document.

![Open simple.pdf in text-editor](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/241dee31f6467d82bc5d8841010c1168.png)

If we examine the document thoroughly, we can get the following details:

- PDF version
- Author Name
- Objects
- Keywords like JavaScript, Encode, Action
- Trailer

**Tool: pdfid.py:** Pdfid.py is used to summarise the objects/keywords found within the document. 

![Use pdfid to analyze the document](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/03616c961224d3428f5cdcfecbb609ff.png)

1. **Objects:** This document contains 18 objects.
2. **Stream:** This document contains 3 streams that we need to examine.
3. **JS / JavaScript:** This document contains 1 JavaScript and 1 JS instance.
4. **/OpenAction:** This indicates that an action will be performed when the document is opened.. It could be running a JavaScript, downloading a payload, etc. Therefore, this object is worth examining.

**Tool: pdf-parser.py:** Pdf-parser.py is a very handy tool that is used to parse the PDF, search objects, filter, etc.

![Shows pdf-parser help](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/3e8e7305d27b8e37afe6a746005b6433.png)

![Shows pdf-parser analysis result](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/d7a963b17a134936503b937fdf93b398.png)

This tool returns all the objects it finds within the  PDF document. 

![Shows pdf-parser analysis result](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/5a8fa92d20559b65b7d9672bb2df473d.png)

The output shows object 1, which contains the keyword `OpenAction` , which is then referring to object 6. We can use the `--object` option to retrieve object 6. 

![Shows pdf-parser analysis result](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/08782db347b2b1b5ad6d4a583b347557.png)

The above output shows object 6, which contains the JavaScript code. The last two results conclude that when this PDF document is opened, OpenAction will be triggered, resulting in the execution of the JavaScript code present in object 6.

![Shows pdf-parser analysis result](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/bcc84a750db29d18aa4b9f0a62bc5763.png)

This returns the only object that points to the JavaScript code.

**Tool: peepdf:** Peepdf is another tool for PDF analysis used to determine if there is any malicious element in the document. It also has an interactive option to interact with these objects. Let's first use this command `peepdf simple.pdf` to retrieve important information about the PDF document.

![Shows peepdf analysis result](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/d69394c65fe2dd8da9aaf29cdc1cfd04.png)

The output shows some key information about the PDF, like:

- The hashes.
- The number of objects/streams/URLS found in the document.
- References to the objects.
- List of suspicious elements like JavaScript/OpenAction, etc.

Let's now use the interactive interface using this command `peepdf -i simple.pdf` . 

![Shows pdf-parser help options](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/1fa401392e67a3c74ff1934b1e89e51e.png)

Some of the key help options are highlighted. Let's use the `object` option to dump object 6:

![Shows pdf-parser analysis result](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/cd8e813f1b7164c66f7c231acd057a31.png)

This not only showed object 6 but also decoded it to show the actual JavaScript code.

Let's use the `extract js` option to view the JavaScript code. The `extract uri` option can also be used to extract URLs within the document.

![Shows pdf-parser analysis result to extract url](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/9fc75cb3c520d1250acd9677796036ff.png)

Excellent, we were able to look at the PDF and extract the IOC from it.  

**Answer the questions below**

> What is the flag found inside the JavaScript code?
> 

```bash
 ubuntu@ip-10-113-143-252:~/Desktop$  peepdf -i simple.pdf 
 PPDF> object 6 << /Type /Action
 /S /JavaScript
 /JS app.alert("THM{Luckily_This_Isn't_Harmful}");
```

> How many OpenAction objects were found within the document? 1
> 

```bash
ubuntu@ip-10-113-143-252:~/Desktop$ peepdf -i simple.pdf
```

> How many Encoded objects were found in the document? 2
> 

```bash
 ubuntu@ip-10-113-143-252:~/Desktop$ peepdf -i simple.pdf
```

> What are the numbers of encoded objects? (Separate with a comma) 15, 18
> 

### **Task 7 - Analyzing Malicious JavaScript**

After analysing the malicious PDF, a junior SOC analyst has extracted the embedded JavaScript and handed it to us for review. Let's examine the JavaScript, deobfuscate what we can, and extract IOCs we can use for detection work.

**Skimming through JS code:** Go to the `/home/remnux/Javascript-code` directory and open the code in a text editor using the following command  `notepad embedded-code.js`

![Shows Javascript file in text-editor](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/d52c665f5f07c65f08e4673ec66b986c.png)

A quick skim shows a few useful clues:

- The code is heavily obfuscated.
- It uses random-looking variable names.
- It needs sandboxed execution or deobfuscation before the URLs become clear.

**Analysing the script with Box.js:** Box.js runs suspicious JavaScript in a controlled environment and records useful behaviour such as network requests and dropped files.

To use `box-js` , run the command `box-js embedded-code.js --timeout 20` ; review the output it creates:

![Shows box-js analysis](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/4476b08f30b929e2bfc112869b1c4f68.png)

Box.js records the URLs requested during execution and writes the findings into a results folder. It also creates a subfolder that contains the output files:

![Lists down output files](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/4ba74acaa7f3acd0b97b854878804736.png)

Go to the folder and inspect `urls.json`. Use the URL list to count the extracted URLs and identify the entry that contains `slideshow`. When you submit the URL, defang the domain using this room format: `hxxp://domain[.]tld/path`. This gives us a quick way to move from obfuscated JavaScript to a small set of IOCs we can review.

**Answer the questions below**

> What is the name of the dumped file that contains information about the URLs?
> 

 urls.json

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image%201.png)

> How many URLs were extracted from JavaScript?
> 

 urls.json

> What is the full URL which contains the keyword slideshow? (defang the URL)
> 

 hxxp://aristonbentre[.]com/slideshow/O1uPzXd2YscA/

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image%202.png)

### Task 8 - Office Docs Analysis

Word Documents are files created using Microsoft Word, a popular word-processing software application. These files typically have a .doc or .docx file extension and can contain text, images, tables, charts, and other types of content. There are two Word document formats.

**What makes a Document Malicious**

- **Macros:** Macros are small VBA scripts that can be embedded in Word documents. They can be used to automate tasks, but they can also be used to execute malicious code. Malicious macros can be used to download and install malware on a user's system, steal sensitive information, or perform other malicious actions.
- **Embedded objects:** Word documents can contain embedded objects such as images, audio or video files, or other types of files. Malicious Word documents can contain embedded objects that are designed to exploit vulnerabilities in the software used to open the file.
- **Links:** Malicious Word documents can contain links to websites that host malware or phishing pages designed to steal user credentials.
- **Exploits:** Word documents can contain code that exploits vulnerabilities in the software used to open the file. These exploits can be used to download and install malware on a user's system or to gain unauthorized access to sensitive data.
- **Hidden Content:** Malicious Word documents can contain hidden content that is not visible to the user but can be used to execute malicious code.

**Analyzing a Malicious Document:** The sample `suspicious.doc`  is placed at `/home/remnux/worddoc`.

**File Type Identification:** We will use a file identification tool `trid`to confirm the file type. The output confirms that the file is indeed a Word document.

![Shows the document type](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/65662029fabfde2a1ba029b68884d088.png)

**Tool: oleid:** Oleid is used to extract basic information about the document to get a better understanding of its structure, as shown below:

![Shows oleid output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/30534538cd1492dbed09f5cc6c08d0e1.png)

The output shows the following information:

- This document name is suspicious.doc
- It is not encrypted
- It does contain VBA macros
- It's a Word Document

**Tool: olemeta:** Olemeta is also used to extract the property information about the streams, as shown below:

![Shows olemeta output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/4d3bd43504f2436367a0958e0057948c.png)

Some key information we got from the output is:

- When the document was created / last saved.
- The author's Name.

**Tool: oletime:** Oletime shows the creation/modification time of different stream objects present in the document as shown below:

![Shows oletimes output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/f6ebfff7dc72a084bad1dbe4bddc28cd.png)

**Tool: olemap:** Olemap displays the details about different sectors of the file, as shown below:

![Shows olemap output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/7388426e8309d5211f9ef9b576302a31.png)

**Tool: olevba:** This is an important tool that is widely used for analysis. Olevba extracts all the VBA objects it finds within the file and also shares the summary of the suspicious elements it finds, as shown below:

![Shows olevba output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/7c586941aea2c4ff78dedc74472f4b7d.png)

The above output shows the macros found within the document. The summary of the suspicious elements is shown below:

![Shows olevba output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/b289787ff3d6c93ee0b75049c10e91df.png)

The above summary shows that

- The document contains the code that will auto-execute when the user opens the document.
- It contains suspicious Base64 encoded strings.
- It also contains PowerShell code.

**Tool: Oledump.py:** Oledump can be used to check if there are any macros embedded in the document streams. The letter `M/m`will be mentioned against the object stream, indicating that this stream is a macro, which needs to be checked.

![Shows oledump output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/5db251a23669fa6346c761ee0758fdf1.png)

This shows that objects 7 and 8 contain the macros which we need to investigate further. We can also use the `--metadata or -M flag` to display the information about the document, most of which we already have obtained from the tools used above.

![Shows oledump output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/ab1343bdbf7714fe62f1f74a680da551.png)

Let's select object 7 using the `-s` flag and see what macro is embedded in the document.

![Shows oletimes output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/a22d75b7f7f9963b511987a9343f90d8.png)

If we examine this VBA code, it shows that it contains a PowerShell Script with base64 encoded string, which will execute when the document opens. Let's use another tool to examine this document

**Tool: ViperMonkey:** ViperMonkey is a tool used for analyzing and emulating the behavior of malicious macros in Microsoft Office documents. Let's run this command against the document and see what it shows:

![Shows ViperMonkey output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/906131af8bb0833c61217230be065146.png)

ViperMonkey runs and emulates the embedded macro in an isolated environment, trying to extract IOCs and useful information.

![Shows ViperMonkey output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/e339b276b46c0f875ed1b5666398a55f.png)

Review the ViperMonkey output carefully. It may include noisy strings, so treat the decoded PowerShell as the source for the final URL.

We can use tools like CyberChef (placed on the Desktop) to deobfuscate the base64 encoded value, as shown below:

![Shows CyberChef output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/7de33dd50f0a52901139db58ad8f08cc.png)

The Base64 decoded result shows the PowerShell command. Follow the decoded command and extract the URL it reaches. We can use another CyberChef recipe Extract URLs to extract the URL from the output, as shown below:

![Shows CyberChef output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/6dcd642dbebbbe5169c22c7550dea46d.png)

We have found the IOC, which is a C2 server. From a SOC Analyst's perspective, we will move on to creating a detection rule on outbound traffic to detect if any host has communicated to this C2 server in the past or if there is any connection in the future. If there is any communication observed, it means that the host has been compromised and needs immediate remedy.

**Answer the questions below**

> What is the author name of the document found during the analysis?
> 

CMNatic

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image%203.png)

> How many macros are embedded in the document?
> 

 2

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image%204.png)

> What is the URL extracted from the suspicious.doc file?
> 

```bash
ubuntu@ip-10-113-143-252:/home/remnux/worddoc$ vmonkey suspicious.doc 
```

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image%205.png)

[http://thmredteam.thm/stage2.exe](http://thmredteam.thm/stage2.exe)

### Task 9 - OneNote

OneNote is a popular note-taking and collaboration tool developed by Microsoft. It allows users to create and organize digital notebooks containing various types of content, such as text, images, audio recordings, and file attachments. OneNote files are saved with a .one or .onenote extension.

To understand how different APT groups have started using OneNote documents in their recent campaigns, let's look at `MalwareBazaar` - the online Malware database for researchers. We can search for OneNote malware by using the search `file_type:one` to display all OneNote documents.

![Malware Bazaar display](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/74d7a7e8a346f7bc2640477804a30be6.png)

We will be using one of the documents from the above list to practice analyzing and see if we can extract some obfuscated code or any IOC.

In the attached VM, go to the path `/home/remnux/OneNoteDocs`, where the `invoice.one` is placed. Let's check whether the document contains embedded code or IOCs.

**File Identification:** We will use the `trid` utility, which is used for file identification. This confirms the file we are investigating is indeed a OneNote document.

![File Identification with trid](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/65d261b8259927996c922a2cf2e9be31.png)

**Extracting Strings:** We can use `strings` commands to see whether the file contains IP addresses, scripts, domains, or other useful strings.

![Shows strings output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/015abe63f6e4c7cf20c065edfdab3940.png)

The output gives us suspicious domains and embedded code references. Let's use another utility, onedump.py, to get the objects found in the document.

**Onedump Utility:** Onedump is a stable tool used to extract and analyze OneNote documents. Let's first check the help options using this command `onedump.py -h`

![Shows onedump output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/e18f6b8b32fd093c01d4083ae1831172.png)

The output shows the flags we need for this task. Let's now use this tool to analyze the `invoice.one` document without any flag using the command `onedump.py invoice.one`

![Shows onedump output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/03ba2aa6153791bb46a823501c0343a8.png)

The output shows that this document contains 6 objects. We can look at each object one by one. Objects 5 and 6 are HTML files, so we will inspect those next.

Let's use the `-s` flag to select the 5th object and the `-d` flag to dump it on the screen.

![Shows onedump output](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/86ca4c98f71431d0d80f487c6ae3fdce.png)

This object contains HTML with obfuscated JavaScript and VBScript. We will save it by using this command `onedump.py -s 5 -d invoice.one > obj5` and open it in notepad using the command `notepad obj5`.

![Shows obfuscated VBscript](https://cdn-images.tryhackme.com/user-uploads/5e8dd9a4a45e18443162feab/room-content/2b7c7c530b016729260c5cec680786e6.png)

This object contains obfuscated script content. The script uses a replace operation to remove `5&` from the text. We can do that in CyberChef with the `Find / Replace` operation, or directly in the terminal while keeping the analysis reproducible.

```bash
for s in 5 6; do
  echo OBJECT=$s
  onedump.py -s $s -d invoice.one 2>&1 | strings | sed 's/5&//g' |
    grep -Ei 'sleep|curl|png|http|rundll32' -A2 -B2
done
```

Read the cleaned output and answer the questions from the script behaviour. Focus on the delay used by the sleep function, the filename used by the cURL download command, and the number of objects listed by `onedump.py invoice.one`.

**Note:** CyberChef is placed on the Desktop if you prefer to perform the same replacement visually.

**Answer the questions below**

> What is the value used in the sleep function?
> 

 15000 

```bash
ubuntu@ip-10-113-143-252:/home/remnux/OneNoteDocs$ strings -n 20 invoice.one

<div id="content">f5&u5&n5&c5&t5&i5&o5&n5& 5&s5&l5&e5&e5&p5&(5&m5&i5&l5&l5&i5&s5&)5&{5&v5&a5&r5& 5&d5&a5&t5&e5& 5&=5& 5&n5&e5&w5& 5&D5&a5&t5&e5&(5&)5&;5&v5&a5&r5& 5&c5&u5&r5&D5&a5&t5&e5& 5&=5& 5&n5&u5&l5&l5&;5&d5&o5& 5&{5& 5&c5&u5&r5&D5&a5&t5&e5& 5&=5& 5&n5&e5&w5& 5&D5&a5&t5&e5&(5&)5&;5& 5&}5&w5&h5&i5&l5&e5&(5&c5&u5&r5&D5&a5&t5&e5& 5&-5& 5&d5&a5&t5&e5& 5&<5& 5&m5&i5&l5&l5&i5&s5&)5&;5&}5&/5&*5&*5& 5&v5&a5&r5& 5&u5&r5&l5& 5&=5& 5&"5&h5&t5&t5&p5&s5&:5&/5&/5&g5&o5&o5&g5&l5&e5&.5&c5&o5&m5&"5&;5& 5&*5&/5&n5&e5&w5& 5&A5&c5&t5&i5&v5&e5&X5&O5&b5&j5&e5&c5&t5&(5&"5&w5&s5&c5&r5&i5&p5&t5&.5&s5&h5&e5&l5&l5&"5&)5&.5&r5&u5&n5&(5&"5&c5&u5&r5&l5&.5&e5&x5&e5& 5&-5&-5&o5&u5&t5&p5&u5&t5& 5&C5&:5&\5&\5&P5&r5&o5&g5&r5&a5&m5&D5&a5&t5&a5&\5&\5&i5&n5&d5&e5&x5&15&.5&p5&n5&g5& 5&-5&-5&u5&r5&l5& 5&"5& 5&+5& 5&u5&r5&l5&,5& 5&05&)5&;5&s5&l5&e5&e5&p5&(5&15&55&05&05&05&)5&;5&v5&a5&r5& 5&s5&h5&e5&l5&l5& 5&=5& 5&n5&e5&w5& 5&A5&c5&t5&i5&v5&e5&X5&O5&b5&j5&e5&c5&t5&(5&"5&s5&h5&e5&l5&l5&.5&a5&p5&p5&l5&i5&c5&a5&t5&i5&o5&n5&"5&)5&;5&s5&h5&e5&l5&l5&.5&s5&h5&e5&l5&l5&e5&x5&e5&c5&u5&t5&e5&(5&"5&r5&u5&n5&d5&l5&l5&35&25&"5&,5& 5&"5&C5&:5&\5&\5&P5&r5&o5&g5&r5&a5&m5&D5&a5&t5&a5&\5&\5&i5&n5&d5&e5&x5&15&.5&p5&n5&g5&,5&W5&i5&n5&d5&"5&,5& 5&"5&"5&,5& 5&"5&o5&p5&e5&n5&"5&,5& 5&35&)5&;5&</div>

```

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image%206.png)

> The cURL command is being used to download from a URL and saving the payload in a png file. What is that file name?
> 

 index1.png

> How many objects are found in the invoice.one document?
> 

 6

![image.png](L2%20-%2013%205%20MalDoc%20Static%20Analysis/image%207.png)

### Task 10 - Conclusion

This was it for this room. In this room, we learned the following:

- The different document types.
- PDF structure.
- How to perform static analysis on documents like PDF, doc, and OneNote.
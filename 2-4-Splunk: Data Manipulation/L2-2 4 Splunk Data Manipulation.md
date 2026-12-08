# L2-2.4. Splunk: Data Manipulation

### Task 1 - Introduction

Data processing, parsing, and manipulation in Splunk are crucial for extracting meaningful insights and enabling effective analysis of machine-generated data. Correctly parsed data allows Splunk to extract fields and values, making them searchable, structured, and ready for analysis. From a security perspective, these capabilities are particularly valuable in identifying and responding to security threats, investigating incidents, and monitoring system health. This is because well-structured data enables analysts to correlate events across multiple sources, detect anomalies more accurately, and create actionable detections or alerts.

### Task 2 - Scenario Briefing

In this scenario, you will play the role of a SOC analyst at MSSP Cybertees Ltd. One of your clients requires ingesting event data into Splunk from a custom source. Splunk must be properly configured to parse and transform the logs appropriately. In this scenario, you will address the following issues.

- **Event Breaking**: Configure Splunk to correctly identify and separate individual events during ingestion
- **Multi-Line Event Parsing**: Configure Splunk to properly handle logs that span multiple lines
- **Sensitive Data Masking**: Mask sensitive information in log data to comply with  PCI DSS (Payment Card Industry Data Security Standard)
- **Field Extraction**: Extract relevant fields from your client's event data

Splunk is installed in the default `/opt` directory, and you will be working with scripts located in `/home/ubuntu/Downloads/scripts` directory. Switch over to the root user with `sudo su` once you have access. 

**Answer the questions below**

> What is the full file path to the Splunk directory?
> 

/opt/splunk

> How many executables are available in the /scripts directory?
> 

3

### Task 3 - How Splunk Processes Data

Splunk identifies timestamps, breaks events apart, assigns source types, and extracts key fields that analysts rely on. This is controlled through Splunk's configuration system and files. Let's examine how data is parsed below.

Splunk supports a wide range of common formats, including CSV, JSON, XML, and raw text. Knowing the structure of your data helps you choose, or create, the right source type and ensures Splunk applies the correct parsing rules.

The `sourcetype` in Splunk is one of the most important settings during data ingestion, as it represents the type of data and how to manage timestamps, line breaks, and field extractions. Splunk comes with many built-in source types for popular log sources, as seen below, but you can also define custom source types.

![A screenshot of the Splunk source types settings displaying default source types.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764385571017.svg)

The `inputs.conf` file instructs Splunk on what data to ingest, where it originates, how to collect it, and what basic metadata to assign, such as `sourcetype`, `host`, or `source`. Check out the following file locations and the example provided below. It is worth noting that apps created in Splunk will also have their own configuration files.

- `/opt/splunk/etc/system/default`This is Splunk's default configuration file location; however, these files are not intended for editing and will be overwritten when updates are made.
- `/opt/splunk/etc/system/local`This location contains custom changes and takes priority over the default file. Create or edit files here.

In this example, we instruct Splunk to monitor a specific log file, specifying both the index and source type.

```bash
[monitor:///path/to/your/data]
disabled = false
index = your_index
sourcetype = your_sourcetype
```

The `props.conf` file defines data parsing settings for specific source types or data sources within Splunk. In the following example, we reference the source type specified in `inputs.conf`, tell Splunk to treat every line as a new event, and define the time format.

```bash
[your_sourcetype]
SHOULD_LINEMERGE = false
TIME_FORMAT = %Y-%m-%d %H:%M:%S
```

**Defining Field Extractions:** You can define custom field extractions in `props.conf` by specifying the source type, field extraction name, and a custom regular expression, for example. In the next task, we will cover another Splunk configuration file that provides a more efficient solution for field extractions.

```bash
[your_sourcetype]
EXTRACT-fieldname1 = regular_expression1
EXTRACT-fieldname2 = regular_expression2
```

**Using the Splunk UI:** Although this room focuses on creating and editing Splunk configuration files from the command line, Splunk also provides a user-friendly web interface for managing many of the same settings. From the UI, you can define source types, create field extractions, manage lookups, and configure additional parsing options without manually editing configuration files.

![A screenshot of the Splunk field settings displaying various fields options within the app.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764385659746.svg)

**Answer the questions below**

> Which configuration file would you edit to instruct Splunk on what data to ingest?
> 

inputs.conf

> What is the full path to Splunk's default configuration files?
> 

/opt/splunk/etc/system/default

### Task 4 - Exploring Configuration Files

In this room, we will be making changes in the `/local` directory.

**Configuration Files** `transforms.conf`

- **Purpose:** Allows you to define data transformations and enrichments on indexed events
- **Example:** Perhaps you want to create a `username` field from the following log line. You could specify the custom field extraction, regular expression, and new field name in the configuration file`User john.doe logged in from 10.0.0.5`

```bash
[extract_username]
REGEX = User\s+(\S+)\s+logged
FORMAT = username::$1
```

`fields.conf`

- **Purpose:** Defines how custom or extracted fields behave in Splunk
- **Example:** Below, `fields.conf` references the `transforms.conf` entry by specifying how to handle our new `username` field

```bash
[username]
INDEXED = true
```

`indexes.conf`

- **Purpose:** Manages the configuration of indexes in Splunk, including storage, retention policies, and access control
- **Example:** Suppose you want to create a new index named `my_index` with specific settings

```bash
[my_index]
homePath = $SPLUNK_DB/my_index/db
coldPath = $SPLUNK_DB/my_index/colddb
thawedPath = $SPLUNK_DB/my_index/thaweddb
maxTotalDataSizeMB = 100000
```

`outputs.conf`

- **Purpose:** Specifies the destination and settings for sending indexed data to various outputs, such as remote Splunk instances or third-party systems
- **Example:** You may choose to forward your indexed data to a remote Splunk indexer

```bash
[tcpout:group1]
server = 10.10.10.100:9997
```

**Stanzas In Splunk:** Splunk configuration files are organized into sections called **stanzas**, which define how Splunk should handle a specific component of its configuration. Every stanza begins with a text label in square brackets `[]`, as shown in the previous examples. This label identifies what the settings entered apply to. Depending on the configuration file, a stanza might represent:

- An index `indexes.conf`
- A sourcetype `props.conf`
- A field transformation `transforms.conf`
- An input source `inputs.conf`
- An output group `outputs.conf`

Answer the questions below

> Which Splunk configuration file is used to define output destinations for indexed data?
> 

outputs.conf

> Take a look at the example transforms.conf entry below. What line would you add to fields.conf to begin defining the custom field?
> 

[extract_sourceip]
REGEX = User\s+(\S+)\s+logged
FORMAT = SourceIP::$1
[SourceIP]

### Task 5 - Creating a Splunk App

**Firing Up Splunk:** Before we can begin building our application, we must get Splunk running.

- Head to `/opt/splunk/bin` directory and run `./splunk start`
- Access the Splunk Dashboard at `MACHINE_IP:8000`

**Creating Your Application:** Once you have accessed the Splunk Dashboard

1. Click the `Manage Apps` cogwheel
2. This page shows the default installed Splunk apps
3. From here, you can `Browse more apps` or `Install app from file`
4. We want to click `Create app` to get started building our application

![A composite screenshot showing the Splunk Apps sidebar with the cog wheel for Manage Apps highlighted and the Apps page with reference numbers.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764413352783.svg)

Next, we need to fill in the details about the app we want to create. Feel free to follow the naming conventions used below and name your app `DataApp`. After filling out the information, click `Save`. Your new app will be placed in the `/opt/splunk/etc/apps` directory of our virtual machine.

![A screenshot of the Splunk create app settings page with the fields entered.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764413285480.svg)

Upon saving, you will now see your new application listed on the `Apps` page.

1. Your new application and relevant information
2. App permissions and status
3. App actionsClick `Launch App`

![A screenshot of the Splunk apps page displaying the newly created DataApp and reference numbers.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764413285534.svg)

**Getting Familiar With the App Directory:** Back on the command line, go ahead and run `ls /opt/splunk/etc/apps` to list the directory contents. You should see your newly created `DataApp` listed first.

List Splunk Apps

```bash
root@tryhackme:/opt/splunk/etc/apps# ls /opt/splunk/etc/apps
DataApp                        splunk-dashboard-studio
SplunkForwarder                splunk_archiver
SplunkLightForwarder           splunk_assist
alert_logevent                 splunk_essentials_9_0
alert_webhook                  splunk_gdi
...
```

Let's now take a closer look at our newly created `DataApp` directory.

Data App Folders

```bash
root@tryhackme:/opt/splunk/etc/apps# cd /opt/splunk/etc/apps/DataApp
root@tryhackme:/opt/splunk/etc/apps/DataApp# ls
bin  default  local  metadata
```

- `bin` Contains custom scripts or executables used by the app
- `default` Stores the app's default configuration files
- `local` Stores modified configuration files
- `metadata` Contains permission metadata for the app

**Generating Logs With Python:** We now know that the `bin` directory contains any scripts that the app will use. Let's create a Python script that generates sample logs.

- Head to the `/bin` directory
- Create a new script with `echo 'print("This is a sample log...")' > samplelogs.py`
- Test your script by running `python3 samplelogs.py`

Log Generator Script

```bash
root@tryhackme:/opt/splunk/etc/apps/DataApp# cd bin
root@tryhackme:/opt/splunk/etc/apps/DataApp/bin# echo 'print("This is a sample log...")' > samplelogs.py
root@tryhackme:/opt/splunk/etc/apps/DataApp/bin# python3 samplelogs.py
This is a sample log...
```

**Creating Inputs:** For Splunk to ingest the logs from our script, it needs to know the location of the script. To do this, we must create an `inputs.conf` file for the newly created app. Head to `/local` in your app directory, use your favorite text editor to create `inputs.conf`, and paste the following lines.

```bash
[script:///opt/splunk/etc/apps/DataApp/bin/samplelogs.py]
INDEX = main
SOURCETYPE = testing
HOST = test
INTERVAL = 5
```

The entry above takes the output from `samplelogs.py` and sends it to the `main` Splunk index every five seconds using our specified `sourcetype` and `host`. Go ahead and restart Splunk now, using `/opt/splunk/bin/splunk restart` for the changes to take effect.

**Verifying Log Ingestion:** Now that we have our script set up and `inputs.conf` configured, you can head back to your Splunk instance to verify log ingestion.

1. Verify you are using your newly created `DataApp`
2. Search `index = main`
3. Set the time range to `All time (real time)`
4. Check the result of your query

![A screenshot of the search page of the newly created DataApp with the search query, time range, and search results highlighted.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764413620211.svg)

Answer the questions below

> When Splunk is first installed, how many default applications are available?
> 

25

> What is the full path to your newly created application directory?
> 

/opt/splunk/etc/apps/DataApp

![image.png](L2-2%204%20Splunk%20Data%20Manipulation/image.png)

![image.png](L2-2%204%20Splunk%20Data%20Manipulation/image%201.png)

### Task 6 - Configuring Event Boundaries

**Understanding the Events:** In this task, we will be utilizing the `vpnlogs` executable. Let's copy over the executable to our app's `/bin` directory with the command below.

- `cp /home/ubuntu/Downloads/scripts/vpnlogs /opt/splunk/etc/apps/DataApp/bin/`

Ensure you're in the `/bin` directory and run the script with `./vpnlogs`. Based on the output, we can see three critical pieces of information that we will want to keep track of.

- `User`: The user who connected
- `Server`: The server the user connected to
- `Action`: Connect to or Disconnect from the server

```bash
User: John Doe, Server: Server B, Action: DISCONNECT
User: Bob Johnson, Server: Server A, Action: CONNECT
User: John Doe, Server: Server D, Action: CONNECT
User: Emily Davis, Server: Server C, Action: CONNECT
User: Bob Johnson, Server: Server B, Action: CONNECT
User: Alice Smith, Server: Server C, Action: DISCONNECT
User: John Doe, Server: Server D, Action: CONNECT
User: Alice Smith, Server: Server C, Action: CONNECT
User: Michael Brown, Server: Server B, Action: DISCONNECT
```

**Ingesting VPN Logs:** Now that we have an understanding of the log type we want to ingest, let's get them into Splunk. We will follow a similar process to the one used in the previous task. We want to add an entry to `inputs.conf` in `/local` to point to the `vpnlogs` executable. Go ahead and add this entry now. Similar to the previous task, we instruct Splunk to run the script every five seconds and ingest the logs into the `main` index, specifying the `sourcetype` and `host`. After adding the entry, restart Splunk with `/opt/splunk/bin/splunk restart`.

```bash
[script:///opt/splunk/etc/apps/DataApp/bin/vpnlogs]
INDEX = main
SOURCETYPE = vpn_logs
HOST = vpn_server
INTERVAL = 5
```

**Checking Out the Logs:** Head back to your app in the Splunk instance and enter the search `index = main sourcetype = vpn_logs` and set your time range to `All time (real time)`. We can now see that the vpn logs are being ingested into Splunk, but there is an issue. Splunk is unable to determine the event boundaries, and each event includes ten lines from the vpn logs.

![A screenshot of the Splunk search for VPN logs displaying the previously ingested event data and incorrectly determined event boundaries.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764560881318.svg)

**Fixing Event Boundaries:** As discussed in the previous tasks, we can specify the processing properties of our indexed events using the `props.conf` file. We will create a regular expression to instruct Splunk on how to identify the end of each event. If you review the sample events generated when we ran the script, you can see that all events end with either `CONNECT` or `DISCONNECT`.

![A screenshot of regex101.com showing the regular expression and test string entered.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764319040700.svg)

**Creating Your Configuration File:** Next, we will need to create the `props.conf` configuration file.

- Navigate to `/opt/splunk/etc/apps/DataApp/local`
- Use your favorite text editor to create `props.conf`
- Paste in the following entry and restart Splunk with `/opt/splunk/bin/splunk restart`

```bash
[vpn_logs]
SHOULD_LINEMERGE = false
MUST_BREAK_AFTER = (CONNECT|DISCONNECT)
```

With the above entry, we are telling Splunk to use the `vpn_logs` source type, not to merge log lines since each line represents a singular event, and to recognize the beginning of a new event after `CONNECT` or `DISCONNECT`.

**Verifying the Changes:** Now that the configurations have been made, head back to your DataApp and run the query `index = main sourcetype = vpn_logs`. Be sure to set the time to `All time (real time)`. As shown in the screenshot below and in your Splunk instance, the event boundaries are now clearly defined, and Splunk recognizes each log line as a unique event. Nice job!

![A screenshot of the Splunk search for VPN logs displaying the correctly formatted event boundaries.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764561512086.svg)

**Answer the questions below**

> Which configuration file is used to specify parsing rules?
> 

props.conf

> What regex pattern is used in the case above to break the events?
> 

(CONNECT|DISCONNECT)

### Task 7 - Parsing Multi-Line Events

**Understanding the Events:** In this task, we will be utilizing the `authentication_logs` executable. Let's copy it over to our app's `/bin` directory and run it using the commands below.

- `cp /home/ubuntu/Downloads/scripts/authentication_logs /opt/splunk/etc/apps/DataApp/bin/`
- `/opt/splunk/etc/apps/DataApp/bin/authentication_logs`

This log clearly contains multiple lines and provides information about the authentication type, machine, timestamp, department, and other relevant details. Let's get started with ingestion and see how we can manage the events using Splunk's configuration files.

```bash
[Authentication]: A login attempt was observed from the user Johny Bil and machine Nepture
at: Fri Nov 28 09:06:53 2025 which belongs to the Development department. The login attempt looks Normal.
```

**Ingesting Authentication Logs:** Just as we have done previously, we need to alter our `inputs.conf` file in the `/local` directory of our app for Splunk to know where the script is located.  Add the entry below to specify the script location, interval, `index`, `sourcetype`, and `host`. Don't forget to restart Splunk after making the changes.

```
[script:///opt/splunk/etc/apps/DataApp/bin/authentication_logs]
index = main
sourcetype = auth_logs
host = auth_server
interval = 5
```

**Checking Out the Logs:** Back in the Splunk instance, head to your app and query `index = main sourcetype = auth_logs`. Ensure your time range is set to `All time (real time)`. The good news is, your logs are being ingested but Splunk is breaking each event into two separate events since it is unable to determine the boundaries. Let's fix this.

![A screenshot of the Splunk search for Auth logs displaying the previously ingested event data and incorrectly determined event boundaries.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764481502014.svg)

**Fixing Event Boundaries:** To address this issue, we will again be using the `props.conf` configuration file to alter our logs processing properties. We know from the previous screenshot that each log begins with the term `[Authentication]`, and we can use this to create a regex pattern and instruct Splunk how to split the events.

Let's go over the new stanza line by line.

- `[auth_logs]` Specifying the `sourcetype` we set in `inputs.conf`
- `SHOULD_LINEMERGE = true` Instructing Splunk that it should combine multiple lines into single events
- `BREAK_ONLY_BEFORE = \[Authentication\]` Break into a new event before the term `[Authentication]`

You can go ahead and add this stanza to your `props.conf` file in the `/local` directory, then restart Splunk.

```bash
[auth_logs]
SHOULD_LINEMERGE = true
BREAK_ONLY_BEFORE = \[Authentication\]
```

**Verifying the Changes:** Let's head back to the Splunk instance and check on the configuration changes we made. Again, use the query `index = main sourcetype = auth_logs` and the previously set time range.

![A screenshot of the Splunk search for Auth logs displaying the corrected multi-line events.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764481709753.svg)

**Answer the questions below**

> Which configuration setting was used to ensure Splunk breaks the event boundary before the specified regex pattern?
> 

BREAK_ONLY_BEFORE

> Which regex pattern did you use in your props.conf file to specify where Splunk should break the events?
> 

\[Authentication\]

### Task 8 - Masking Sensitive Data

Masking sensitive fields, such as credit card numbers, is crucial for maintaining compliance with standards like the Payment Card Industry Data Security Standard (PCI DSS) and the Health Insurance Portability and Accountability Act (HIPAA). Splunk offers features such as field masking and anonymization to safeguard sensitive data.

**Understanding the Events:** Let's now use the final script in our `Downloads` folder. You can go ahead and copy it over now, then run it with the commands below.

- `cp /home/ubuntu/Downloads/scripts/purchase-details /opt/splunk/etc/apps/DataApp/bin/`
- `/opt/splunk/etc/apps/DataApp/bin/purchase-details`

Based on the output, you can see that the logs track the user and credit card numbers used in purchases.

```bash
User Emma made a purchase with credit card 5555-5555-5555-5555.
User Sophia made a purchase with credit card 6011-1111-1111-1117.
User Michael made a purchase with credit card 5555-5555-5555-5555.
User David made a purchase with credit card 6011-1234-5678-9012.
User Olivia made a purchase with credit card 6011-1234-5678-9012.
```

**Ingesting Purchase Logs:** Let's get these logs into Splunk by altering our `inputs.conf` file. Add the stanza below.

```bash
[script:///opt/splunk/etc/apps/DataApp/bin/purchase-details]
index = main
sourcetype = purchase_logs
host = order_server
interval = 5
```

**Setting Up Event Boundaries:** Instead of jumping straight into Splunk, let's use what we learned previously about event boundaries and set up a regular expression to help Splunk identify the boundary of each event. Back at [regex101(opens in new tab)](https://regex101.com/), insert the expression `\d{4}\.`, and the sample logs from above as the test string. This expression matches any digit from `0-9`, repeats the token four times, and matches the literal `.` character which is the end of each log line.

![A screenshot of regex101.com showing the regular expression and test string entered.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764482217653.svg)

**Altering Processing Properties:** Now that we have a working regular expression, we must add a new stanza to `props.conf`.

- Add the following stanza to `/opt/splunk/etc/apps/DataApp/local/props.conf`
- Restart Splunk with `/opt/splunk/bin/splunk restart`

```bash
[purchase_logs]
SHOULD_LINEMERGE = true
MUST_BREAK_AFTER = \d{4}\.
```

**Checking Out the Logs:** Back in Splunk, run the search `index = main sourcetype = purchase_logs` and set your time range to `All time (real time)`. As shown below, and in your Splunk instance, the logs are indeed being ingested, and the event boundaries are correct. We have one issue, though: sensitive customer credit card information is unmasked for everyone to see. Let's fix it!

![A screenshot of the Splunk search for Purchase logs displaying the previously ingested data, set up event boundaries, and sensitive customer data.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764562757947.svg)

**Masking Credit Card Information:** To mask the sensitive data, we need to make some changes to our `props.conf` file. By utilizing the `sedcmd` setting in our previously made stanza, we can mask the last 12 digits of each credit card number that appear in the event data. This setting is based on the Unix command `sed` and allows us to use regular expression substitution to replace values with a masking pattern.

- Open up your `props.conf` file in `/local`
- Locate the previously made stanza for `purchase_logs`
- Add `SEDCMD-cc = s/-\d{4}-\d{4}-\d{4}/-XXXX-XXXX-XXXX/g` to your stanza
- Restart Splunk with `/opt/splunk/bin/splunk restart`

Your newly altered stanza should appear as follows.

```bash
[purchase_logs]
SHOULD_LINEMERGE = true
MUST_BREAK_AFTER = \d{4}\.
SEDCMD-cc = s/-\d{4}-\d{4}-\d{4}/-XXXX-XXXX-XXXX/g
```

Before examining the events in Splunk, let's briefly break down the above addition.

- `SEDCMD-cc` SED command setting with a name of our choosing. `cc` in this case
- `s/-\d{4}-\d{4}-\d{4}/-XXXX-XXXX-XXXX/g` The regex pattern we wish to match, along with the replacement values

**Verifying the Changes:** Back in your app, enter the query `index = main sourcetype = purchase_logs` and set your time range to `All time (real time)`. You have successfully used Splunk's configuration files to mask sensitive customer credit card information. Nicely done!

![A screenshot of the Splunk search for Purchase logs displaying masked sensitive customer credit card data.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764563017191.svg)

Answer the questions below

> Which payment security standard did you adhere to by masking sensitive customer credit card information?
> 

PCI DSS

> What is the full value of the SEDCMD you used in props.conf?
> 

s/-\d{4}-\d{4}-\d{4}/-XXXX-XXXX-XXXX/g

### Task 9 - Extracting Custom Fields

Submit the query `index = main sourcetype = vpn_logs`, and let's take a look at the events. Each event has three distinct fields: `User`, `Server`, and `Action`. Let's dive into some of Splunk's other configuration files and begin our extraction.

![A screenshot of the Splunk search for VPN logs displaying the fields that need to be extracted.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764563359977.svg)

**Creating a Regex Pattern:** Let's once again take a look at the sample event logs from the `vpnlogs` executable. We will use the sample logs to create a regex pattern that helps extract our three target fields. Back on [regex101(opens in new tab)](https://regex101.com/), paste in the following regular expression, and the example logs below into the test string.

- `User:\s(.+?),\sServer:\s(.+?),\sAction:\s(\w+)`

```bash
User: John Doe, Server: Server B, Action: DISCONNECT
User: Bob Johnson, Server: Server A, Action: CONNECT
User: John Doe, Server: Server D, Action: CONNECT
User: Emily Davis, Server: Server C, Action: CONNECT
User: Bob Johnson, Server: Server B, Action: CONNECT
User: Alice Smith, Server: Server C, Action: DISCONNECT
User: John Doe, Server: Server D, Action: CONNECT
User: Alice Smith, Server: Server C, Action: CONNECT
User: Michael Brown, Server: Server B, Action: DISCONNECT
```

This pattern captures all three fields and organizes them into groups, as shown in the screenshot below.

![A screenshot of regex101.com showing the regular expression, test string, and groups.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764482709280.svg)

**Configuring Transformations:** As discussed in Task 4, `transforms.conf` allows you to define data transformations and enrichments on indexed events. Let's create this new file in the `/local` directory of our app and paste in the stanza below.

```bash
[vpn_custom_fields]
REGEX = User:\s(.+?),\sServer:\s(.+?),\sAction:\s(\w+)
FORMAT = User::$1 Server::$2 Action::$3
WRITE_META = true
```

With this entry, we assign a name to our field extraction, `vpn_custom_fields`, specify the regex pattern, and provide the format so that Splunk knows how to name the extracted fields.

**Updating the Processing Properties:** The next step is to update your `props.conf` file. This is as simple as adding a line to our `vpn_logs` stanza to specify the name of our field extraction. Your updated `props.conf` stanza should appear as follows. Note how we are referencing the `vpn_custom_fields` naming convention from `transforms.conf`.

```bash
[vpn_logs]
SHOULD_LINEMERGE = false
MUST_BREAK_AFTER = (CONNECT|DISCONNECT)
TRANSFORM-vpn = vpn_custom_fields
```

**Configuring Fields:** The last step is to create a `fields.conf` file in your `/local` directory. We previously discussed that this configuration file defines how custom or extracted fields behave in Splunk. With this entry, we instruct Splunk to treat our extracted values as indexed fields, ensuring they are recognized and searchable. Go ahead and create `fields.conf`, add the entries below, and restart Splunk with `/opt/splunk/bin/splunk restart` and jump back into your DataApp!

```bash
[User]
INDEXED = true

[Server]
INDEXED = true

[Action]
INDEXED = true
```

**Verifying Field Extraction:** Let's run the same query as before and see how our event data is looking.

- `index = main sourcetype = vpn_logs`

Awesome! You have successfully performed custom field extraction using a range of Splunk configuration files. Now your events are searchable by these fields.

![A screenshot of the Splunk search for VPN logs displaying the correctly extracted fields.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764563714291.svg)

**Purchase Log Field Extraction:** In the previous task, we ingested purchase logs and masked the sensitive customer credit card information. Your next task is to configure Splunk to extract the `User` and `CC_Number` fields from those events.

- Start with `transforms.conf` and add an entry for your field extraction using the regular expression below`^User\s+([A-Za-z]+(?:\s+[A-Za-z]+)*?)\s+made a purchase with credit card\s+([0-9]{4}(?:-XXXX){3}|(?:\d{4}[\s-]?){3}\d{4})\.`
- Next, update your `props.conf` configuration file
- Alter `fields.conf` to introduce your new fields
- Restart Splunk

 
**Answer the questions below**

> After performing field extraction on the purchase logs, how many User field values exist within the event data?
> 

14

> How many unique masked CC_Number field values were extracted from the events?
> 

10

### Task 10 - Conclusion

**Splunk** data processing, covering:

- **Core Skills:** Parsing raw data, defining event boundaries, handling multi-line logs, masking sensitive information, and extracting custom fields.
- **Configuration:** Working with configuration files and creating basic Splunk apps.
- **SOC Relevance:** These abilities are essential for **SOC analysts** to build cleaner indexes and improve environmental visibility.
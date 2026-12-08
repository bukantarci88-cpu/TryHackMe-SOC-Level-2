# L2-2.5. Splunk: Fixit

In this scenario, you've just completed your third screening interview for a SOC Level 2 role at MSSP Cybertees Ltd, and you're now faced with the final assessment to test your knowledge. You'll be given access to a Splunk instance receiving network logs from an unknown source. The data isn't arriving in a usable state, so before you can analyze what's happening on the network, you must Fixit!

#### **Phase 1: Fixing Event Boundaries**

The first phase of your challenge is to fix the event boundaries for the incoming logs. As seen in the screenshot below and in your Splunk instance, the raw data is being ingested and Splunk cannot determine where one event ends and the next begins, making the data impossible to analyze. Go ahead and jump into the Fixit app's configuration files to get started!

![A screenshot of the Splunk Fixit app search page displaying the query index = main, the time range last 24 hours, and the event logs returned from the search.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1764585103705.svg)

#### **Phase 2: Extracting Custom Fields**

The next phase of your challenge requires the extraction of meaningful fields from your client's event data. You can accomplish this by updating the Fixit app’s configuration files or by creating field extractions directly through the Splunk UI.

Use the sample logs below to help extract the following fields

- `Username`
- `Department`
- `Domain`
- `URI`
- `SourceIP`
- `Country`

```bash
[Network-log]: User named Emily Clark from Finance department accessed the resource Cybertees.THM/contact.html from the source IP 192.168.1.4 and country
Japan at: Mon Dec  1 10:13:38 2025
[Network-log]: User named Robert Wilson from HR department accessed the resource Cybertees.THM/signup.html from the source IP 10.0.0.2 and country
Germany at: Mon Dec  1 10:13:42 2025
[Network-log]: User named Patricia Allen from Finance department accessed the resource Cybertees.THM/checkout.html from the source IP 172.16.0.1 and country
Mexico at: Mon Dec  1 10:13:48 2025
```

## **Phase 3: Analyzing Event Data**

Once the log data is flowing in correctly and the fields have been extracted, it's time to begin your analysis. Using the available data, apply your skills to uncover what's happening on the network!

**Answer the questions below**

> 1. What is the full path to the Fixit app directory in your instance? (in the terminal you can find that in the splunk/apps directorty) /opt/splunk/etc/apps/fixit
> 

![image.png](L2-2%205%20Splunk%20Fixit/image.png)

> 2. Investigate the inputs.conf configuration file of the Fixit app. What is the full path of the network-logs script? (the inputs.conf is in the default folder) /opt/splunk/etc/apps/fixit/bin/network-logs
> 

![image.png](L2-2%205%20Splunk%20Fixit/image%201.png)

> 3. Which Splunk stanza setting will you use to define the event boundaries for the scenario logs? BREAK_ONLY_BEFORE
> 

![image.png](L2-2%205%20Splunk%20Fixit/image%202.png)

> 4. Which regex pattern should be used to define the start of each event? ^\[Network-log\]:
> 

![image.png](L2-2%205%20Splunk%20Fixit/image%203.png)

> 5. After you’ve extracted the relevant fields, what Domain appears in the log data? Cybertees.THM
> 

index=main sourcetype=network_logs | table Username Department Domain URI SourceIP Country

![image.png](L2-2%205%20Splunk%20Fixit/image%204.png)

> 6. How many Username field values exist within the events generated? 28
> 

**`stats dc(Username)`** dc means "distinct count". Counts how many unique usernames exist across all events.

**`index=main sourcetype=network_logs | stats dc(Username)`**

![image.png](L2-2%205%20Splunk%20Fixit/image%205.png)

> 7. How many URI field values were you able to extract from the available logs? 12
> 

**`stats dc(URI)`** Same idea, counts how many unique URI values (page paths) were extracted.

**`index=main sourcetype=network_logs | stats dc(URI)`**

![image.png](L2-2%205%20Splunk%20Fixit/image%206.png)

> 8. As you begin analyzing the network traffic, how many individual /products pages appear in the data? 2
> 

**`URI="products*" | stats dc(URI)`** Filters to only events where the URI starts with "products", then counts the unique ones.

**`index=main sourcetype=network_logs URI="products*" | stats dc(URI)`**

![image.png](L2-2%205%20Splunk%20Fixit/image%207.png)

> 9. What is the only URI field value found in the event data without a file extension? /sales/
> 

**`regex URI!=".\w+$"`** Filters out URIs that end with a dot followed by letters (i.e., a file extension like .html, .pdf). What's left is URIs with no extension.

**`index=main sourcetype=network_logs | regex URI!=".\w+$" | stats values(URI)`**

![image.png](L2-2%205%20Splunk%20Fixit/image%208.png)

> 10. Who is the most active User on the network? Robert Wilson
> 

**`top Username`** Returns usernames sorted by how often they appear. The first result is the most active user

**`index=main sourcetype=network_logs | top Username`**

![image.png](L2-2%205%20Splunk%20Fixit/image%209.png)

> 11. How many unique IP ranges are represented in the observed network traffic? 3
> 

**`rex field=SourceIP "^(?<ip_range>\d+)."`** Extracts the first octet of the IP (e.g., 10.x.x.x from 192.x.x.x) into a new field called ip_range. Then dc(ip_range) counts how many unique ranges there are.

**`index=main sourcetype=network_logs | rex field=SourceIP "^(?<ip_range>\d+)." | stats dc(ip_range)`**

![image.png](L2-2%205%20Splunk%20Fixit/image%2010.png)

> 12. Which user accessed the secret-document.pdf on your client's server? Sarah Hall
> 

**`URI="secret-document.pdf" | stats values(Username)`** Filters to events where someone accessed secret-document.pdf, then shows which user(s) did it.

**`index=main sourcetype=network_logs URI="secret-document.pdf" | stats values(Username)`**

![image.png](L2-2%205%20Splunk%20Fixit/image%2011.png)
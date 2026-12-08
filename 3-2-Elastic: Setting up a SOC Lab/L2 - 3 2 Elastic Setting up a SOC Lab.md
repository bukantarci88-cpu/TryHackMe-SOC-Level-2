# L2 - 3.2. Elastic: Setting up a SOC Lab

### Task 1 - Introduction

The Elastic Stack enables security teams to ingest massive volumes of data and transform them into actionable insights. In this room, you'll explore Elastic's core architecture and get hands-on experience building a SOC lab to ingest, search, and investigate log data from multiple sources.

### Task 2 - Elastic Stack Architecture

The Elastic Stack is a search and analysis platform designed to help analysts manage data from a wide variety of sources, forming the foundation of the modern Security Information and Event Management (SIEM) solution. 

![A graphical depiction of an Elastic deployment including Elastic Agents, Beats, Elasticsearch, and Kibana showing the collection, storage, processing, and visualization of log data.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770091367196.svg)

**Stack Components**

**Elasticsearch:** Core search engine and data store that indexes logs, alerts, and security data for fast searching and analysis; uses **TCP 9200** by default.

**Kibana:** Web-based interface for visualizing, searching, dashboarding, and investigating Elasticsearch data; uses **port 5601** and does not store data.

**Elastic Agents:** Lightweight endpoint services that collect and send logs, metrics, and security data to Elastic; replace individual Beats and make outbound connections.

**Fleet Server:** Centralized management service for Elastic Agents, handling deployment, policies, configuration, and updates; commonly uses **TCP 8220**.

**Extended Elastic Components**

- [Integrations(opens in new tab)](https://www.elastic.co/integrations/data-integrations): Elastic has created many integrations for third-party services, software, and infrastructure that allow for easy ingestion of logs and metrics
- [Beats(opens in new tab)](https://www.elastic.co/beats): Lightweight data shippers designed to collect specific types of log data. Examples include Packetbeat for network data and Metricbeat for system metrics
- [Logstash(opens in new tab)](https://www.elastic.co/logstash): Used to ingest, parse, and transform data before it is indexed. Often used when logs require complex parsing or enrichment

In a typical Elastic-based deployment, data is collected from endpoints and servers by Elastic Agents and managed centrally using Fleet Server. The data is then ingested and indexed into Elasticsearch, making it searchable and available for analysis. Analysts interact with this data through Kibana, using dashboards, searches, and visualizations to conduct investigations and gain visibility across the environment.

Answer the questions below

> Which component of the Elastic Stack represents the interface analysts use to visualize log data?
> 

Kibana

> Which Elastic component would you use to manage the agents deployed across your client's infrastructure?
> 

Fleet Server

### Task 3 - Deploying Elasticsearch and Kibana

In this task, we will install Elasticsearch and Kibana on a Linux machine. The `.deb` installers have been sourced directly from the official Elastic website and have been placed in the `/home/ubuntu/Downloads/elastic` directory. In a production environment, you would typically download these using `wget` or `curl`, or by adding the Elastic APT repository to ensure you are installing the latest releases.

**Installing Elasticsearch:** Let's begin by switching over to the `root` user, navigating to the `Downloads/elastic` directory, and using the `dpkg` command to install Elasticsearch. During installation, Elastic will create a password for the built-in superuser. Go ahead and mark this down, as you will need it later.

Elasticsearch Installation

```bash
ubuntu@soclabelastic:~$ sudo su
root@soclabelastic:/home/ubuntu# cd Downloads/elastic
root@soclabelastic:/home/ubuntu/Downloads/elastic# ls
elasticagent elasticsearch.deb kibana.debroot@soclabelastic:/home/ubuntu/Downloads/elastic# dpkg -i elasticsearch.deb
Preparing to unpack elasticsearch.deb ...
Creating elasticsearch group... OK
Creating elasticsearch user... OK
Unpacking elasticsearch (9.2.4)
--------------------------- Security autoconfiguration information ------------------------------

Authentication and authorization are enabled.
TLS for the transport and HTTP layers is enabled and configured.

The generated password for the elastic built-in superuser is : <sample_password> # <- password
```

**Setting Elasticsearch Resources:** Using your favorite text editor, create the following file and add the two lines below. Doing so will ensure Elasticsearch runs efficiently while staying within the memory limits of your VM:

- `/etc/elasticsearch/jvm.options.d/heap.options`

```bash
-Xms1g
-Xmx1g
```

**Starting Elasticsearch:** Now that we have Elasticsearch installed and the resources set up, let's start it, enable it, and check its status. Enabling the service in your home lab ensures that Elasticsearch starts every time you boot your lab machine.

Elasticsearch Start

```bash
root@soclabelastic:/home/ubuntu/Downloads/elastic# systemctl start elasticsearch
root@soclabelastic:/home/ubuntu/Downloads/elastic# systemctl enable elasticsearch
root@soclabelastic:/home/ubuntu/Downloads/elastic# systemctl status elasticsearch
● elasticsearch.service - Elasticsearch
    Loaded: loaded (/usr/lib/systemd/system/elasticsearch.service; enabled; preset: enabled)
    Active: active (running) since Tue 2026-01-27 06:38:44 UTC; 42s ago
    ...
```

**Installing Kibana:** Next, we'll install Kibana, the web interface for the Elastic Stack. Ensure you are running as the `root` user, then use `dpkg` to install the Kibana package.

Kibana Installation

```bash
root@soclabelastic:/home/ubuntu/Downloads/elastic# dpkg -i kibana.deb
Preparing to unpack kibana.deb ...
Unpacking kibana (9.2.4) ...
Setting up kibana (9.2.4) ...
Creating kibana group... OK
Creating kibana user... OK
Created Kibana keystore in /etc/kibana/kibana.keystore
...
```

**Kibana Configuration:** Before starting Kibana, we will make two small additions to the configuration file to assist us with the Fleet server installation in the next task. Go ahead and open the following file in your text editor of choice, then add the two lines at the bottom of the file:

- `/etc/kibana/kibana.yml`

```bash
xpack.encryptedSavedObjects.encryptionKey: "soc-lab-training-key-32chars-long!"
xpack.fleet.registryUrl: "http://localhost:8081"
```

Kibana Start

```bash
root@soclabelastic:/home/ubuntu/Downloads/elastic# systemctl start kibana
root@soclabelastic:/home/ubuntu/Downloads/elastic# systemctl enable kibana
root@soclabelastic:/home/ubuntu/Downloads/elastic# systemctl status kibana
● kibana.service - Kibana
    Loaded: loaded (/usr/lib/systemd/system/kibana.service; enabled; preset: enabled)
    Active: active (running) since Tue 2026-01-27 07:21:34 UTC; 5min ago
      ...
```

**Accessing the UI:** By default, Kibana binds to the `localhost` on port `5601`. Go ahead and open the browser in your lab machine and navigate to `http://localhost:5601/`.  

 Create an enrollment token`/usr/share/elasticsearch/bin/elasticsearch-create-enrollment-token -s kibana`

1. Create a verification code`/usr/share/kibana/bin/kibana-verification-code`

Once your enrollment token and verification code have been generated, head back to the browser:

1. Enter your enrollment token
2. Click `Configure Elastic` to continue
3. Enter your verification code and click `Verify`
4. Wait for Elastic and Kibana to set up
5. Enter the `elastic` username and the password generated during install
6. Click `Explore on my own`

If you missed the password during the Elasticsearch installation or need to reset it, you can use the command below to generate a new one:

- `/usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic`

![A composite screenshot of the Kibana setup showing the enrollment token, verification code, configuration, and Elastic credentials.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1776126200378.svg)

![A screenshot of the Kibana homepage after logging in.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1769572129285.svg)

**Answer the questions below**

> Which port does the Kibana web interface run on by default?
> 

5601

> Access the Kibana menu in the top left of the Kibana home page. What is the name of the first section that is listed?
> 

Analytics - in Kibana allows you to visualize, explore, and uncover actionable insights from your Elastic data using dashboards, maps, and reporting tools

### Task 4 - Deploying Fleet Server and Elastic Agent

**Fleet Installation:** From the previous task, you should be on the Kibana home page. From here, we will begin setting up the Fleet server:

1. Click the Kibana menu in the top left
2. Scroll down to `Management`
3. Select `Fleet`
4. From the Fleet home page, click `Add Fleet Server`

![A composite screenshot of the Kibana menu highlighting the Fleet section and the main Fleet menu highlighting “Add Fleet Server”.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770294739586.svg)

In the Add a Fleet Server flyout, let's fill in the details of our server:

1. Enter the name `fleet-server`
2. Enter your lab machine IP as the URL `https://MACHINE_IP:8220`
3. Click `Generate Fleet Server policy`

![A screenshot of the Add a Fleet Server menu highlighting the Name, URL, and Generate Fleet Server policy.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770294739558.png)

From here, Elastic will generate a command for you to run in your terminal to install Fleet Server on your host. In your home lab or a production environment, this command will download the Elastic Agent archive from Elastic, unzip it, and install Fleet Server. In this room, the executable has already been placed in the lab machine for ease of use. In the `Install Fleet Server to a centralized host` section:

1. Click the OS dropdown and select `Linux x86_64`
2. Copy the command starting at `./elastic-agent`

![A screenshot of the Add a Fleet Server menu highlighting the OS dropdown and installation command.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770294739629.png)

We will need to make one modification to the command you copied. Go ahead and add the line `--insecure` at the bottom of your command. The `--insecure` flag is required because this lab uses self-signed TLS certificates, allowing Elastic Agent to connect without certificate verification. Next, navigate to `/home/ubuntu/Downloads/elastic/elasticagent`, ensure you're running as `root`, and enter the command.

Note: You can use the `Pluma` text editor in your VM to edit the command.

Fleet Installation

```bash
root@soclabelastic:/home/ubuntu/Downloads/elastic# cd elasticagent
root@soclabelastic:/home/ubuntu/Downloads/elastic/elasticagent# ./elastic-agent install \
  --fleet-server-es=https://MACHINE_IP:9200 \
  --fleet-server-service-token=<your_token> \
  --fleet-server-policy=fleet-server-policy \
  --fleet-server-es-ca-trusted-fingerprint=<your_fingerprint> \
  --fleet-server-port=8220 \
  --install-servers \
  --insecure

Elastic Agent will be installed at /opt/Elastic/Agent and will run as a service. Do you want to continue? [Y/n]:Y
[   =] Service Started  [1m3s] Elastic Agent successfully installed, starting enrollment.
...
Successfully enrolled the Elastic Agent.
[=== ] Done  [1m32s]
Elastic Agent has been successfully installed.
```

**Verifying Installation:** You will see in your terminal output that the Elastic Agent has been successfully installed. Let's head back to Kibana to verify. If you look below the command that you previously copied, you will see that the Fleet Server is now connected. When you install Fleet Server on a host, it automatically installs the Elastic Agent as well to monitor system activity. This is perfect for us because we are installing everything on a single machine. If you were working in a production environment and wanted to install agents on multiple hosts, you'd continue enrolling Agents here. With the Fleet Server connected, you can now:

1. Exit the flyout menu
2. Refresh the page to see your newly installed Fleet Server and Elastic Agent
3. Click `Fleet Server Policy`

![A composite screenshot showing the Fleet Server connected and healthy Fleet Server.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1776127024168.svg)

**Agent Policies and Integrations:** Agent policies allow you to define what data an Elastic Agent collects and how it behaves. Each policy is applied to enrolled agents and ensures consistent data collection across hosts. Policies are composed of integrations, which define what data is collected and how it is processed. You can see below that our agent currently has two integrations, Fleet Server and System. Both of these are native integrations for the Elastic Agent when you install Fleet Server, as we did in the previous step.

![A screenshot of the Fleet Server Policy home page highlighting the integrations.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770429709852.svg)

**Confirming Log Ingestion**

1. From the Kibana menu in the top-left corner, select `Discover`
2. Select the `logs-*` Data view in the top left to view incoming logs from your VM
3. From here, we can investigate interesting fields associated with our logs
4. View our incoming Linux logs

![A composite screenshot of the Kibana menu highlighting the Discover option and the Discover homepage highlighting the Data view, fields, and log data.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770429709856.svg)

Answer the questions below

> What is the name of the default integration used to collect system metrics and log data from your host?
> 

System

> In your VM terminal, create a new user with useradd testuser.
In Discover, enter the query [process.name](http://process.name/): "useradd" to highlight the useradd events. What is the event.dataset field value of the associated logs?
> 

system.auth

> Add testuser to the sudoers group with gpasswd -a testuser sudo. Enter the query [process.name](http://process.name/): "gpasswd" to highlight the log. What is the full message field value for the event created?
> 

user testuser added by root to group sudo

### Task 5 - Integrating Apache Web Logs

**The TryHatMe Infrastructure:** Imagine you've been hired to monitor a small but growing hat company named **TryHatMe**. They host their boutique shop on a Linux server, and their primary storefront is accessible on port `8080`. Before we dive into the logs, let's see what we are protecting. Navigate to the site now:

`http://MACHINE_IP:8080`

Take a moment to click around the shop, view the `About` page, and perhaps add a few items to your cart. Every click you make is recorded as an event by the server.

![A screenshot of the TryHatMe home page.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770469153001.png)

Every time a browser requests a page, the web server records the interaction in an access log file. Access logs list all sorts of useful information, such as the time of the request, the page you requested, and your IP address. Let's view the raw logs in the terminal to see what the server sees. Go ahead and check out the following file:

- `/var/log/apache2/access.log`

Investigating Access Logs

```bash
root@soclabelastic:/home/ubuntu/Downloads/elastic# tail /var/log/apache2/access.log
10.10.10.10 - - [30/Jan/2026:06:36:20 +0000] "GET /contact.html HTTP/1.1" 200 1021 "http://MACHINE_IP:8080/index.html" "Mozilla/5.0"
10.10.10.10 - - [30/Jan/2026:06:36:21 +0000] "GET /style.css HTTP/1.1" 200 991 "http://MACHINE_IP:8080/contact.html" "Mozilla/5.0"
...
```

Perhaps this log file isn't so tough to look at now since there are only a few logs, but imagine there are hundreds or thousands. By sending our logs to Elastic, we can make event analysis much easier.

**Elastic Integrations:** Let's now explore Elastic integrations in more detail and begin ingesting Apache web logs:

1. Click the Kibana menu in the top left
2. Scroll down to `Management`
3. Select `Integrations`
4. Access the `Integrations` home page

![A composite screenshot of the Kibana menu highlighting the Integrations section and the Integrations main menu.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770431831233.svg)

**Apache HTTP Server Integration** 

1. Search `Apache HTTP Server`
2. Select the integration
3. Click `Add Apache HTTP Server`

![A composite screenshot of the Integrations main menu, highlighting the Apache HTTP Server integration and the Apache HTTP Server integration menu, highlighting “Add Apache HTTP Server”.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770431983053.svg)

Next, we will ensure that the integration is being applied to the correct Agent policy:

1. Keep the default name
2. Select `Existing hosts`
3. Ensure the `Fleet Server Policy` is selected
4. Click `Save and Continue`
5. Click `Save and deploy changes`

![A composite screenshot of the Add Apache HTTP Server integration menu and the Save and deploy changes screen.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770432575033.svg)

**Confirming Log Ingestion**

Let's head back to Discover and see how our web logs are coming in:

1. Select the `logs-*` Data view
2. Enter the query `event.module: "apache"`

![A screenshot of the Discover homepage highlighting the Data view and active query.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770433351143.png)

Answer the questions below

> What is the event.dataset field value for the Apache access logs?
> 

apache.access

> Head to /secret.html on the TryHatMe site. Using Discover, investigate the user_agent.original field from the recent requests. What is the hidden flag value?
> 

THM{access_log_secrets!}

### Task 6 - Managing Custom Log Types

**Custom Log Types**

![A graphic of a sample VPN log with numbers corresponding to the related numbered list.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770436750569.svg)

From the example above, we can identify six key fields that need to be parsed and managed in Elasticsearch. While our next integration makes it straightforward to monitor and ship custom log files, we still need to ensure these fields are properly extracted so they can be searched and analyzed in Kibana.

In a real environment, these logs would be generated in real time as users authenticate to a VPN service. For this lab, we'll simulate the activity by running a script that generates sample log data. The script will create a file containing 500 VPN log entries at `/var/log/vpnlog`. Make sure you're using the `root` user:

1. Run the Python script to generate the VPN logs`python3 /home/ubuntu/Downloads/scripts/vpnlog.py`
2. Check out the logs in your terminal`tail /var/log/vpnlog`

**Building an Ingest Pipeline:** Before we instruct Elastic where to ingest our logs from, we need to tell it how to handle the custom logs. Let's head back to Kibana to create an ingest pipeline. Ingest pipelines allow us to process incoming events before they are indexed, enabling us to extract structured fields from raw log data. In our previous System and Apache integrations, this parsing was handled automatically by Elastic. However, because we're working with a custom log source, we need to explicitly define how Elasticsearch should parse and manage this data.

From the Kibana menu:

1. Scroll down to `Management`
2. Select `Stack Management`
3. Select `Ingest Pipelines`
4. Click `Create pipeline` → `New pipeline`

![A composite screenshot of the Kibana menu highlighting Stack Management, the Management menu highlighting Ingest Pipelines, and the Ingest Pipelines main menu highlighting Create pipeline.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1776130216135.svg)

In the Create pipeline flyout menu:

1. Name your pipeline `vpn.logs.pipeline`
2. Give a short description
3. Click `Add a processor`

![A screenshot of the Create pipeline flyout menu highlighting the Name, Description, and Add a processor button.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770086613550.png)

**Adding Processors:** Processors define the actions Elasticsearch takes on an event as it is ingested. The Grok processor extracts multiple fields from the raw `message` field by matching specific parts of each log entry. The Date processor converts our `event.time_string` field into the native `@timestamp` field. Now add these processors:

1. **Grok**Field: `message`Pattern: `%{TIMESTAMP_ISO8601:event.time_string} %{WORD:event.action} %{USER:user.name} %{IP:source.ip} %{IP:vpn.client.ip} %{NOTSPACE:vpn.server.region}`
2. **Date**Field: `event.time_string`Formats: `ISO8601`Target field: `@timestamp`

![A composite screenshot showing adding a Grok and Date processor for the ingest pipeline.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1769922847026.svg)

After adding both processors, we should see them in the Create pipeline home screen:

- Click `Create pipeline`

![A screenshot of the Create pipeline main menu, highlighting the added processors and the Create pipeline button.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1769923479009.svg)

**Filestream Integration:** Now that we have the ingest pipeline built, we can work to get our VPN logs into Elastic using another integration. Let's head back to the integration menu and take a look:

1. Click the Kibana menu in the top left
2. Scroll down to `Management`
3. Select `Integrations`
4. Search `Custom Logs (Filestream)`
5. Select the integration
6. Click `Add Custom Logs (Filestream)`

![A composite screenshot of the Integrations main menu, highlighting the Custom Logs (Filestream) integration and the Custom Logs (Filestream) main menu.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1776131025841.svg)

Next, we will apply the integration to the correct Agent policy, use our ingest pipeline, and ensure it points to our newly created `vpnlog` file:

1. Keep the default name
2. Select the `Change defaults` dropdown
3. Enter the `/var/log/vpnlog` path
4. Enter `vpn.logs.pipeline` to match the ingest pipeline we created
5. Select `Existing hosts`
6. Ensure the `Fleet Server Policy` is selected
7. Click `Save and Continue`
8. Click `Save and deploy changes`

![A composite screenshot of the Add Custom Logs (Filestream) integration flyout menu highlighting the name, change defaults, path, ingest pipeline, server policy, and save and continue.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770447910834.svg)

**Confirming Log Ingestion and Parsing:** To confirm that we have correctly configured the integration and our ingest pipeline, let's pivot back to Discover:

1. Enter the query `event.module: "filestream"`
2. Set the time to `Last 24 hours`
3. Build a table with our new fields by clicking the `+` next to the following fields`event.actionuser.namesource.ipvpn.client.ipvpn.server.region`
4. Click `Save`
5. Give your Discover session the name `VPN Logs` and a description, then save, as we will use it in the next task

![A composite screenshot of Kibana Discover with a table built for the newly ingested VPN logs and the Save session menu.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770453767851.svg)

**Answer the questions below**

> Investigate the newly ingested VPN log data. Who is the most active user on the network?
> 

s.summer

> What is the source.ip of the user you identified in the previous question?
> 

72.14.24.1

### Task 7 - Creating Dashboards and Visualizations

**Creating the Dashboard:** From Discover, go ahead and click the Kibana sidebar menu:

1. Select `Dashboards`
2. Click `Create dashboard`

![A composite screenshot of the Kibana menu, highlighting Dashboards and the Dashboards main menu, highlighting Create dashboard.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770030894258.svg)

Our new dashboard is looking pretty barren at the moment, so let's go ahead and add some data by adding the search we saved in the previous task:

1. Select `Add from library` in the top right or at the bottom of the page
2. Search for and select the saved search, `VPN Logs`, from the previous task

![A composite screenshot of the New dashboard main menu, highlighting the Add from library option and the Add from library flyout, highlighting the VPN Logs saved session.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770462690519.svg)

We now have a clean overview of the VPN log data that was ingested in the previous task.

![A screenshot of the newly created dashboard with the VPN Logs saved search.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770729493115.png)

**Adding Visualizations:** While the above view is useful, it closely resembles what we could already see in Discover. To gain deeper insight and highlight patterns more effectively, we'll add visualizations to enhance our view of the log data. On the top right, click `Add` then `Visualization`. Let's focus on the `event.action` field, which tracks connections to our VPN service:

1. Enter the query `event.module: "filestream"`
2. Set the time to `Last 24 hours`
3. Change the chart type to `Pie`
4. Drag or select the `event.action` field for `Slice by`
5. Set the Metric to `Count`
6. Check out the `connection_start` field value, which accounted for 46.8% or 234 records

![A screenshot of a pie chart visualization highlighting the query, time range, Pie chart, Slice by, Metric, and the pie chart.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770471985454.png)

**Enhanced Visualizations:** This is very handy for giving us a quick look at the total number of connections over our selected time period, but what if we want a more detailed look? Perhaps we want to see the connections as they occurred over time. Let's make some changes to our current visualization:

1. Change the graph type to `Line`
2. `Horizontal axis` to `@timestamp`
3. Keep the `Vertical axis` the same
4. Set the `Breakdown` to `event.action`
5. Now we can view the total for each `event.action` for a given 30-minute time period

Go ahead and click `Save and return` in the top right corner.

![A screenshot of a line graph visualization highlighting the graph type, Horizontal axis, Vertical axis, Breakdown, and a point in the line graph.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770474374824.png)

Kibana dashboards are fully modular, allowing analysts to drag and drop searches and visualizations into layouts that best support investigation and monitoring. Let's practice creating a few more by answering the questions below.

![A screenshot of the newly created dashboard showing the VPN Logs saved search and the line graph for event.action.](https://cdn-images.tryhackme.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1770728332205.png)

Answer the questions below

> Create a new Pie chart visualization using the search event.action: "auth_fail". In Slice by, add the [user.name](http://user.name/) field and set the Metric to Count. What percent of auth_fail events does the user p.mallow account for? (e.g., 82.7%)
> 

62.5%

> Using your dashboard, experiment with creating a visualization for the vpn.server.region field. Which field value represents the least accessed vpn.server.region?
> 

us-west-1

> Investigate the vpn.client.ip field. Which vpn.client.ip was only logged 26 times within the available data?
> 

10.10.10.116

### Task 8 - Conclusion

- **Installation**: Setting up Elasticsearch (the search and analytics engine) and Kibana (the visualization interface) on a **Linux** host.
- **Data Ingestion**: Collecting native Linux system logs and **Apache** web logs using **Fleet Server** and an **Elastic Agent**.
- **Advanced Integration**: Onboarding a custom **VPN** log source to expand data coverage.
- **Visualization**: Creating dashboards and visualizations in Kibana to transform raw log data into actionable security insights.
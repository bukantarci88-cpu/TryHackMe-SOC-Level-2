# L2 - 3.5. Slingshot

**Slingway Inc.**, a leading toy company, has recently detected suspicious activity on its e-commerce web server and potential unauthorized modifications to its database. To investigate the incident, you have been brought in to analyze the available logs and determine the scope and impact of the attack. To aid in your investigation, you've been provided with access to an Elastic Stack instance containing logs from the suspected compromise. Below are the credentials required to access the Kibana dashboard. Slingway's IT team noted that the suspicious activity began on **July 26, 2023**.

![Slingshot graphic including the THM logo.](https://tryhackme-images.s3.amazonaws.com/user-uploads/616945d482ef350052080da1/room-content/616945d482ef350052080da1-1772157668560.svg)

#### **Task - The Slingshot Investigation**

Once you've accessed the Kibana homepage, head to Discover to begin your investigation. A premade Data view has been set up with all the log data needed to uncover potential suspicious activity. 

1. Ensure you're using the `apache_logs` Data view
2. Set the time frame from `Jul 26, 2023 @ 00:00:00.000 → now`
3. Investigate the event data

![image.png](L2%20-%203%205%20Slingshot/image.png)

**Answer the questions below**

> What is the attacker's IP address? 10.0.2.15
> 

![image.png](L2%20-%203%205%20Slingshot/image%201.png)

> What is the first scanner that the attacker ran against the web server? Nmap Scripting Engine
> 

![image.png](L2%20-%203%205%20Slingshot/image%202.png)

> What is the User Agent of the directory enumeration tool that the attacker used on the web server? Mozilla/5.0 (Gobuster)
> 

![image.png](L2%20-%203%205%20Slingshot/image%203.png)

> In total, how many `404` responses did the attacker receive when enumerating the web server? 1867
> 

![image.png](L2%20-%203%205%20Slingshot/image%204.png)

> What flag was discovered in one of the directories identified during enumeration? a76637b62ea99acda12f5859313f539a  (A HTTP response status 200 **✅ The request was successful)**
> 

![image.png](L2%20-%203%205%20Slingshot/image%205.png)

> What login page did the attacker discover using the directory enumeration tool?  /admin-login.php  (A HTTP response status 401 🔒 **Unauthorized — authentication is required or has failed.)**
> 

![image.png](L2%20-%203%205%20Slingshot/image%206.png)

> What is the User-Agent of the brute-force tool that the attacker used on the admin panel? Mozilla/4.0 (Hydra)
> 

![image.png](L2%20-%203%205%20Slingshot/image%207.png)

> What `username:password` combination did the attacker use to gain access to the admin page? admin:thx1138
> 

![image.png](L2%20-%203%205%20Slingshot/image%208.png)

![image.png](L2%20-%203%205%20Slingshot/image%209.png)

> What flag was included in the file that the attacker uploaded to the `/admin/upload.php` directory?
> 

THM{ecb012e53a58818cbd17a924769ec447} (A HTTP response status 404 means **Not Found — the server could not find the requested resource.S**

![image.png](L2%20-%203%205%20Slingshot/image%2010.png)

> What was the first command the attacker ran using the web shell?
> 

whoami  (attackers often probe admin panchat gptels and upload functionality. A **200 response** or a successful upload request would be much more important than hundreds of failed 404/401 attempts. So the filter was used to reduce noise and focus on meaningful events during threat hunting.

![image.png](L2%20-%203%205%20Slingshot/image%2011.png)

> Which file was accessed via Local File Inclusion (LFI) to retrieve database credentials? config-db.php
> 

![image.png](L2%20-%203%205%20Slingshot/image%2012.png)

> What is the name of the database the attacker exported via `/phpmyadmin`? customer_credit_cards
> 

![image.png](L2%20-%203%205%20Slingshot/image%2013.png)

> What flag does the attacker insert into the database using import.php?  c6aa3215a7d519eeb40a660f3b76e64c
> 

![image.png](L2%20-%203%205%20Slingshot/image%2014.png)

![User profile photo.](https://tryhackme.com/_next/static/media/avatar.ebbf6d3be11b4b7c.svg)

![image.png](L2%20-%203%205%20Slingshot/image%2015.png)
# ATT&CK — Web 专项索引（人工挑选）


## 1 资产侦察与测绘

- T1583 Acquire Infrastructure
  - T1583.001 Domains
  - T1583.006 Web Services
- T1584 Compromise Infrastructure
  - T1584.004 Server
  - T1584.006 Web Services
- T1588 Obtain Capabilities
  - T1588.005 Exploits
- T1589 Gather Victim Identity Information
  - T1589.001 Credentials
  - T1589.002 Email Addresses
- T1590 Gather Victim Network Information
  - T1590.002 DNS
  - T1590.005 IP Addresses
- T1592 Gather Victim Host Information
  - T1592.002 Software
- T1593 Search Open Websites/Domains
  - T1593.001 Social Media
  - T1593.002 Search Engines
- T1594 Search Victim-Owned Websites
- T1595 Active Scanning
  - T1595.001 Scanning IP Blocks
  - T1595.002 Vulnerability Scanning
  - T1595.003 Wordlist Scanning
- T1596 Search Open Technical Databases
  - T1596.001 DNS/Passive DNS
  - T1596.002 WHOIS
  - T1596.003 Digital Certificates
- T1597 Search Closed Sources
- T1608 Stage Capabilities
  - T1608.001 Upload Malware
  - T1608.005 Link Target
- T1681 Search Threat Vendor Data

## 2 Web 应用漏洞

- T1189 Drive-by Compromise
- T1190 Exploit Public-Facing Application
- T1199 Trusted Relationship
- T1203 Exploitation for Client Execution
- T1505 Server Software Component
  - T1505.001 SQL Stored Procedures
  - T1505.002 Transport Agent
  - T1505.003 Web Shell
  - T1505.004 IIS Components
  - T1505.005 Terminal Services DLL
- T1648 Serverless Execution

## 3 认证与会话

- T1078 Valid Accounts
  - T1078.001 Default Accounts
  - T1078.004 Cloud Accounts
- T1110 Brute Force
  - T1110.001 Password Guessing
  - T1110.002 Password Cracking
  - T1110.003 Password Spraying
  - T1110.004 Credential Stuffing
- T1528 Steal Application Access Token
- T1539 Steal Web Session Cookie
- T1552 Unsecured Credentials
  - T1552.001 Credentials In Files
  - T1552.004 Private Keys
  - T1552.007 Container API
- T1555 Credentials from Password Stores
- T1556 Modify Authentication Process
  - T1556.006 Multi-Factor Authentication
  - T1556.007 Hybrid Identity
- T1606 Forge Web Credentials
  - T1606.001 Web Cookies
  - T1606.002 SAML Tokens
- T1621 Multi-Factor Authentication Request Generation
- T1697 Steal Application Specific Passwords

## 4 发现与收集

- T1069 Permission Groups Discovery
- T1082 System Information Discovery
- T1083 File and Directory Discovery
- T1087 Account Discovery
- T1213 Data from Information Repositories
  - T1213.002 Sharepoint
  - T1213.003 Code Repositories
- T1526 Cloud Service Discovery
- T1530 Data from Cloud Storage
- T1538 Cloud Service Dashboard
- T1580 Cloud Infrastructure Discovery
- T1613 Container and Resource Discovery
- T1619 Cloud Storage Object Discovery

## 5 影响（Web）

- T1485 Data Destruction
- T1491 Defacement
  - T1491.001 Internal Defacement
  - T1491.002 External Defacement
- T1498 Network Denial of Service
  - T1498.001 Direct Network Flood
- T1499 Endpoint Denial of Service
  - T1499.004 Application or System Exploitation
- T1531 Account Access Removal
- T1565 Data Manipulation
  - T1565.001 Stored Data Manipulation
  - T1565.002 Transmitted Data Manipulation
  - T1565.003 Runtime Data Manipulation

## 6 数据外泄

- T1041 Exfiltration Over C2 Channel
- T1048 Exfiltration Over Alternative Protocol
- T1071 Application Layer Protocol
  - T1071.001 Web Protocols
- T1567 Exfiltration Over Web Service
  - T1567.001 Exfiltration to Code Repository
  - T1567.002 Exfiltration to Cloud Storage
  - T1567.003 Exfiltration to Text Storage Sites
  - T1567.004 Exfiltration Over Webhook

## 7 C2 over Web ★

- T1090 Proxy
  - T1090.001 Internal Proxy
  - T1090.002 External Proxy
  - T1090.003 Multi-hop Proxy
  - T1090.004 Domain Fronting
- T1102 Web Service
  - T1102.001 Dead Drop Resolver
  - T1102.002 Bidirectional Communication
  - T1102.003 One-Way Communication
- T1568 Dynamic Resolution
  - T1568.002 Domain Generation Algorithms
- T1573 Encrypted Channel
  - T1573.001 Symmetric Cryptography
  - T1573.002 Asymmetric Cryptography
- T1665 Hide Infrastructure

## 8 云与容器 ★

- T1525 Implant Internal Image
- T1535 Unused/Unsupported Cloud Regions
- T1537 Transfer Data to Cloud Account
- T1578 Modify Cloud Compute Infrastructure
  - T1578.001 Create Snapshot
  - T1578.002 Create Cloud Instance
  - T1578.003 Delete Cloud Instance
  - T1578.004 Revert Cloud Instance
- T1609 Container Administration Command
- T1610 Deploy Container
- T1611 Escape to Host
- T1651 Cloud Administration Command
- T1666 Modify Cloud Resource Hierarchy
- T1671 Cloud Application Integration

## 9 规避与混淆

- T1027 Obfuscated Files or Information
  - T1027.001 Binary Padding
  - T1027.002 Software Packing
  - T1027.006 HTML Smuggling
  - T1027.009 Embedded Payloads
  - T1027.010 Command Obfuscation
  - T1027.013 Encrypted/Encoded File
- T1132 Data Encoding
  - T1132.001 Standard Encoding
  - T1132.002 Non-Standard Encoding
- T1140 Deobfuscate/Decode Files or Information
- T1553 Subvert Trust Controls
  - T1553.002 Code Signing
  - T1553.004 Install Root Certificate
- T1677 Poisoned Pipeline Execution

## 10 AI/LLM 衍生

- T1682 Query Public AI Services
- T1683 Generate Content
- T1698 Indirect Prompt Injection
- T1699 Direct Prompt Injection
- T1700 AI-Enabled Exfiltration

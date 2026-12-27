<!-- 01-Pre-Engagement/README.md -->
# 1. Pre-engagement Interactions

## 📝 Definition
This is the planning phase. Before any packet is sent, the rules of the game must be established. The goal is to define the scope, legal boundaries, and expectations of the test to avoid legal issues and service disruptions.

## ✅ Scoping Checklist
- [ ] **Target Definition:** precise IP ranges, domains, and subdomains.
- [ ] **Exclusions:** Systems that strictly *cannot* be touched (e.g., legacy production servers, third-party medical devices).
- [ ] **Rules of Engagement (RoE):**
    - Allowed attack types (Social Engineering? Physical? DoS?).
    - Testing window (24/7 or specific hours?).
    - Communication channels (Emergency contact if a server goes down).
- [ ] **Legal:** Signed authorization (Get Out of Jail Free card).

## 🛠️ Key Questions to Ask
1. Is this a Blackbox, Greybox, or Whitebox test?
2. Are we testing in Production or Staging environments?
3. How should critical vulnerabilities be reported immediately?


<!-- 01-Pre-Engagement/Rules_of_engagement.md -->
# Rules of Engagement (RoE)

**Client:** [Company Name]
**Consultant/Pentester:** [Your Name]
**Date:** [MM/DD/YYYY]

---

## 1. Testing Window
Definition of allowed timeframes for test execution.

- [ ] **24/7:** Testing allowed at any time.
- [ ] **Business Hours:** Only from 09:00 to 18:00 (Mon-Fri).
- [ ] **After Hours:** Only after 19:00 or weekends.
- [ ] **Other:** ________________________

## 2. Exploitation Techniques
What is allowed and what is strictly prohibited during the engagement.

| Technique | Allowed? | Notes |
| :--- | :---: | :--- |
| **Active Exploitation** | YES / NO | Running exploits that may crash services. |
| **Social Engineering** | YES / NO | Phishing, Vishing, SMS attacks. |
| **Physical Access** | YES / NO | Attempting to enter offices/server rooms. |
| **DoS / Stress Test** | YES / NO | Denial of Service attacks. |
| **WAF/IPS Bypass** | YES / NO | Evasion techniques against firewalls. |
| **Data Exfiltration** | YES / NO | Extracting real PII data for Proof of Concept. |

## 3. Communication & Emergency
In case a critical service goes down or an intrusion is detected by the Blue Team.

* **Primary Contact (Client):**
    * Name: __________________
    * Phone (24h): __________________
    * Email: __________________

* **Primary Contact (Consultant):**
    * Name: [Your Name]
    * Phone: [Your Phone]

## 4. Evidence Handling
* Should screenshots of sensitive data be anonymized in the final report? (Yes/No)
* Must extracted data (DB dumps) be deleted immediately after verification? (Yes/No)

## 5. Post-Engagement Cleanup
The consultant commits to removing:
* Installed shells/backdoors.
* Test user accounts.
* Temporary files or scripts.

---
**Signatures:**

__________________________
[Client Representative]

__________________________
[Consultant Name]


<!-- 01-Pre-Engagement/Scope_Worksheet.md -->
# Scope Definition Worksheet

> This document defines the technical boundaries of the engagement. Please list all assets to be tested.

## 1. Target Information

### A. Web Applications / URLs
| Application Name | URL | Environment (Prod/Staging) | Role needed? (Admin/User) |
| :--- | :--- | :--- | :--- |
| e.g., Main Portal | https://portal.company.com | Staging | Yes, 2 roles |
| | | | |

### B. IP Ranges / Network
| Description | IP Address / CIDR | Hosting Provider (AWS/Azure/On-prem) |
| :--- | :--- | :--- |
| e.g., VPN Gateway | 192.168.1.1 | On-premise |
| | | |

## 2. Exclusions (Do Not Attack)
*List any IP or specific subdomain that strictly CANNOT be tested.*
1. __________________________
2. __________________________

## 3. Technical Constraints
* **WAF/IPS:** Is there an active firewall? (Yes/No)
    * *If Yes, should we whitelist the Pentester's IP?* (Yes/No)
* **Cloud:** Do we need to notify the Cloud Provider? (Yes/No)

## 4. Objectives (Flags)
What is the main goal?
- [ ] Find as many vulnerabilities as possible.
- [ ] Prove access to a specific database (PII).
- [ ] Test the Blue Team's detection capabilities.

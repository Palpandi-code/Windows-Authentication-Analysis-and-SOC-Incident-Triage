# Windows Authentication Log Analysis and SOC Incident Triage Using Splunk Enterprise

## Project Overview

This project demonstrates a SOC L1 investigation using Splunk Enterprise to analyse Windows Security Event Logs, investigate failed authentication activity, assess potential brute-force indicators and perform evidence-based incident triage.

The investigation includes authentication baseline analysis, caller process validation, publisher certificate analysis and digital signature verification.

## Objectives

- Analyse Windows Security Event Logs.
- Establish an authentication baseline.
- Investigate failed logon events.
- Analyse Windows logon types.
- Identify potential brute-force indicators.
- Validate the associated caller process.
- Perform SOC L1 incident triage.

## Lab Environment

| Component | Description |
|---|---|
| Endpoint | Windows Host |
| SIEM | Splunk Enterprise |
| SIEM Server | Ubuntu Virtual Machine |
| Log Collection | Splunk Universal Forwarder |
| Log Source | Windows Security Event Logs |
| Index | main |
| Source | WinEventLog:Security |
| Sourcetype | WinEventLog:Security |
| Query Language | SPL |
| Investigation Period | Last 7 Days |

## Lab Architecture

```text
Windows Host
     |
     v
Windows Security Event Logs
     |
     v
Splunk Universal Forwarder
     |
     v
Splunk Enterprise (Ubuntu VM)
     |
     v
SOC Analysis and Incident Triage
```

## Investigation Process

### Step 1: Initial Log Discovery

Performed an initial search to identify available logs and confirm log ingestion.

**SPL Query:**

```spl
index=*
```

**Findings:**

- 142,747 events were returned.
- One host was identified.
- Eight sources and eight sourcetypes were observed.
- Windows Security Event Logs were available.

![Initial Log Discovery](./Screenshots/01_log_discovery%282%29.webp)

---

### Step 2: Index Identification

Identified the index containing the collected logs.

**SPL Query:**

```spl
index=*
| stats count by index
```

**Findings:**

- Index: main
- Total events: 144,759

![Index Identification](./Screenshots/02_index_check%282%29.webp)

---

### Step 3: Authentication Log Discovery

Filtered Windows Security Event Logs to identify successful and failed authentication events.

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |

**SPL Query:**

```spl
index="main" source="wineventlog:security" sourcetype="WinEventLog:Security"
| search EventCode IN (4624,4625)
```

**Findings:**

- 1,134 authentication events were identified.
- Both successful and failed logon events were available for analysis.

![Authentication Logs](./Screenshots/03_authentication_logs%282%29.webp)

---

### Step 4: Authentication Baseline

Calculated successful and failed logon counts to establish an authentication baseline.

**SPL Query:**

```spl
index="main" source="wineventlog:security" sourcetype="WinEventLog:Security"
| search EventCode IN (4624,4625)
| stats count by EventCode
```

**Findings:**

| Authentication Activity | Event ID | Count |
|---|---:|---:|
| Successful Logons | 4624 | 1,136 |
| Failed Logons | 4625 | 1 |
| Total | | 1,137 |

- Successful logon rate: 99.91%
- Failed logon rate: 0.09%

Only one failed logon was identified during this search.

![Authentication Count](./Screenshots/04_authentication_count%282%29.webp)

---

### Step 5: Failed Logon Investigation

Isolated failed authentication events for further investigation.

**SPL Query:**

```spl
index="main" source="wineventlog:security" sourcetype="WinEventLog:Security"
| search EventCode=4625
```

**Findings:**

- One failed logon event was identified.
- No repeated authentication failure pattern was observed.
- Further investigation was performed to understand the failure.

![Failed Logon](./Screenshots/05_failed_logon%282%29.webp)

---

### Step 6: Failed Logon Event Analysis

Examined the raw Windows Security Event Log to identify the failure reason, caller process and authentication information.

| Field | Observed Value |
|---|---|
| Event ID | 4625 |
| Failure Reason | Unknown user name or bad password |
| Status | 0xC000006D |
| Sub Status | 0xC000006A |
| Caller Process ID | 0x14d8 |
| Caller Process | AsusSoftwareManager.exe |
| Source Network Address | Not recorded |
| Source Port | Not recorded |
| Logon Process | Advapi |
| Authentication Package | Negotiate |

The sub-status code 0xC000006A indicates an incorrect password.

The failed authentication request was associated with ASUS Software Manager.

![Failed Logon Details](./Screenshots/06_failed_logon_details%282%29.webp)

---

### Step 7: Field Extraction

Displayed relevant fields in a structured table to simplify the investigation.

**SPL Query:**

```spl
index="main" source="wineventlog:security" sourcetype="WinEventLog:Security"
| search EventCode=4625
| table _time EventCode Account_Name Source_Network_Address Logon_Type Failure_Reason Caller_Process_Name
```

**Findings:**

- Event ID: 4625
- Logon Type: 2 (Interactive)
- Source Network Address: Not recorded
- Caller Process: AsusSoftwareManager.exe
- Failure Reason: Unknown user name or bad password

The interactive logon type does not independently establish that a user manually entered an incorrect password.

![Field Extraction](./Screenshots/07_field_extraction%282%29.webp)

---

### Step 8: Successful Logon Type Analysis

Analysed successful logon events to understand endpoint authentication behaviour.

**SPL Query:**

```spl
index="main" source="wineventlog:security" sourcetype="WinEventLog:Security"
| search EventCode=4624
| stats count as successful_logins by Logon_Type
| sort - successful_logins
```

**Findings:**

| Logon Type | Description | Count |
|---|---|---:|
| 5 | Service | 1,097 |
| 2 | Interactive | 48 |
| 0 | System | 7 |
| Total | | 1,152 |

- Service logons accounted for approximately 95.23% of successful logons.
- No Type 3 (Network) or Type 10 (Remote Interactive) successful logons were observed in this search.

![Logon Types](./Screenshots/08_logon_types%282%29.webp)

---

### Step 9: Caller Process Path Validation

Investigated the executable associated with the failed authentication event.

**Caller Process:**

```text
AsusSoftwareManager.exe
```

**Process Path:**

```text
C:\Windows\System32\DriverStore\FileRepository\asussci2.inf_amd64_01a5341a45b84f7d\ASUSSoftwareManager\AsusSoftwareManager.exe
```

**Findings:**

- The executable was located using Windows File Explorer.
- The file was present in the Windows DriverStore directory.
- Other ASUS software components were present in the same directory.

![Process Path](./Screenshots/09_process_path%282%29.webp)

---

### Step 10: Publisher Certificate Validation

Examined the executable's code-signing certificate to identify its publisher.

| Field | Observed Value |
|---|---|
| Publisher | ASUSTeK COMPUTER INC. |
| Certificate Issuer | DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1 |
| Valid From | April 2, 2024 |
| Valid Until | April 2, 2027 |

The certificate identified ASUSTeK COMPUTER INC. as the software publisher.

![Publisher Certificate](./Screenshots/10_publisher_certificate%282%29.webp)

---

### Step 11: Digital Signature Verification

Examined the ASUSTeK digital signature using Windows file properties.

**Findings:**

- Signer: ASUSTeK COMPUTER INC.
- Signature Status: This digital signature is OK.
- Signing Date: September 12, 2026.

Windows confirmed that the ASUSTeK digital signature was valid.

![Digital Signature Verification](./Screenshots/11_digital_signature%284%29.webp)

---

### Step 12: Signature Information

Reviewed the available embedded and catalog signatures.

**Findings:**

- ASUSTeK and Microsoft embedded signatures were listed.
- Microsoft catalog signatures were present.
- SHA-256 was listed as the digest algorithm.
- The ASUSTeK signature was verified in the previous step.

![Signature Information](./Screenshots/12_signature_details%282%29.webp)

---

## Investigation Summary

| Investigation Area | Finding |
|---|---|
| Authentication Events | 1,137 |
| Successful Logons | 1,136 |
| Failed Logons | 1 |
| Failure Rate | 0.09% |
| Failed Logon Type | Interactive (Type 2) |
| Failure Cause | Incorrect password |
| Source Network Address | Not recorded |
| Caller Process | AsusSoftwareManager.exe |
| Publisher | ASUSTeK COMPUTER INC. |
| ASUS Digital Signature | Valid |
| Brute-Force Indicators | Not identified |

## Incident Triage and Final Verdict

| Category | Assessment |
|---|---|
| Severity | Low |
| Classification | Likely benign authentication failure |
| Brute-Force Indicators | Not identified |
| Caller Process | Likely legitimate |
| Escalation Required | No |
| Investigation Status | Closed |

### Reason for Closure

- Only one failed authentication event was identified.
- No repeated authentication failure pattern was observed.
- The associated executable was present in the Windows DriverStore directory.
- The publisher was identified as ASUSTeK COMPUTER INC.
- The ASUSTeK digital signature was confirmed as valid.

Based on the available evidence, the event was classified as a likely benign authentication failure and closed without escalation in this lab investigation.

## Investigation Limitations

- Searches were performed using a rolling seven-day time range while new logs were being collected. Therefore, event counts varied between searches.
- A timestamp difference of five hours and thirty minutes was observed between the raw event and Splunk display time. Timezone settings require verification before timeline correlation.
- A valid digital signature supports executable authenticity and integrity but does not independently prove that all process activity is benign or that the inspected file was identical at the time of the event.
- The investigation was limited to the available logs from a single Windows endpoint.

## Skills Demonstrated

- Splunk Enterprise
- Search Processing Language (SPL)
- SIEM Monitoring
- Windows Security Event Log Analysis
- Authentication Monitoring
- Windows Event ID Analysis
- Logon Type Analysis
- Brute-Force Indicator Assessment
- Caller Process Investigation
- Digital Signature Verification
- SOC L1 Incident Triage
- Evidence-Based Incident Classification
- Security Investigation Documentation

## Conclusion

This project demonstrates a practical SOC L1 investigation of Windows authentication activity using Splunk Enterprise.

An isolated failed logon associated with ASUS Software Manager was investigated through authentication log analysis, process path validation, publisher certificate analysis and digital signature verification.

No brute-force indicators were identified within the reviewed logs. Based on the available evidence, the event was classified as likely benign and closed without escalation.

This investigation highlights the importance of contextual analysis and evidence-based decision-making in Security Operations.

# Windows Authentication Log Analysis and SOC Incident Triage Using Splunk Enterprise

## Project Overview

This project demonstrates a SOC L1 investigation using Splunk Enterprise to analyse Windows Security Event Logs, establish an authentication baseline, investigate failed logon activity and identify potential brute-force indicators.

The investigation focuses on understanding authentication behaviour, analysing failed logon events, validating the associated caller process and making an evidence-based incident triage decision.

## Objectives

- Identify and analyse Windows Security Event Logs.
- Establish a successful and failed authentication baseline.
- Investigate failed logon activity.
- Analyse Windows logon types.
- Identify potential brute-force indicators.
- Validate the caller process and its digital signature.
- Perform incident classification and escalation assessment.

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
| Query Language | Search Processing Language (SPL) |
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
SOC Log Analysis and Incident Triage
```

## Investigation Process

### Step 1: Initial Log Discovery

Performed an initial search to identify available logs in Splunk and confirm that events were being received from the Windows endpoint.

**SPL Query:**

```spl
index=*
```

**Findings:**

- 142,747 events were returned.
- One host was identified.
- Eight sources and eight sourcetypes were observed.
- Windows Security Event Logs were available for investigation.

![Initial Log Discovery](screenshots/01_log_discovery.webp)

### Step 2: Index Identification

Identified the index containing the collected logs.

**SPL Query:**

```spl
index=*
| stats count by index
```

**Findings:**

- The logs were available in the `main` index.
- A total of 144,759 events were returned during this search.

![Index Identification](screenshots/02_index_check.webp)

### Step 3: Authentication Log Discovery

Filtered Windows Security Event Logs to identify successful and failed logon events.

**Windows Event IDs:**

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |

**SPL Query:**

```spl
index="main" source="WinEventLog:Security" sourcetype="WinEventLog:Security"
| search EventCode IN (4624,4625)
```

**Findings:**

- 1,134 authentication events were identified.
- Both successful and failed logon events were available for analysis.

![Authentication Logs](screenshots/03_authentication_logs.webp)

### Step 4: Authentication Baseline

Calculated the number of successful and failed logon events to understand authentication behaviour.

**SPL Query:**

```spl
index="main" source="WinEventLog:Security" sourcetype="WinEventLog:Security"
| search EventCode IN (4624,4625)
| stats count by EventCode
```

**Findings:**

| Authentication Activity | Event ID | Count |
|---|---|---:|
| Successful Logons | 4624 | 1,136 |
| Failed Logons | 4625 | 1 |
| Total | | 1,137 |

- Successful logon rate: 99.91%
- Failed logon rate: 0.09%

Only one failed logon was observed, with no repeated authentication failure pattern in this search.

![Authentication Count](screenshots/04_authentication_count.webp)

### Step 5: Failed Logon Investigation

Isolated Event ID 4625 to investigate the failed authentication activity.

**SPL Query:**

```spl
index="main" source="WinEventLog:Security" sourcetype="WinEventLog:Security"
| search EventCode=4625
```

**Findings:**

- Only one failed logon event was identified.
- No repeated failed logon attempts were observed within the selected time range.
- Further investigation was performed to understand the failure.

![Failed Logon](screenshots/05_failed_logon.webp)

### Step 6: Failed Logon Event Analysis

Expanded the raw Windows Security Event Log to examine the failure reason, authentication information, network information and caller process.

**Key Findings:**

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

The sub-status code `0xC000006A` indicates an incorrect password.

The failed authentication request was associated with ASUS Software Manager. No source network address was recorded in the event.

![Failed Logon Details](screenshots/06_failed_logon_details.webp)

### Step 7: Field Extraction

Displayed relevant fields from the failed logon event in a structured table to simplify the investigation.

**SPL Query:**

```spl
index="main" source="WinEventLog:Security" sourcetype="WinEventLog:Security"
| search EventCode=4625
| table _time EventCode Account_Name Source_Network_Address Logon_Type Failure_Reason Caller_Process_Name
```

**Findings:**

- Event ID: 4625
- Logon Type: 2 (Interactive)
- Source Network Address: Not recorded
- Failure Reason: Unknown user name or bad password
- Caller Process: AsusSoftwareManager.exe

The event contained both computer and user account information.

Although the logon type was interactive, the caller process information does not establish that a user manually entered an incorrect password.

![Field Extraction](screenshots/07_field_extraction.webp)

### Step 8: Successful Logon Type Analysis

Analysed successful logon events to understand the authentication behaviour of the Windows endpoint.

**SPL Query:**

```spl
index="main" source="WinEventLog:Security" sourcetype="WinEventLog:Security"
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

Service logons accounted for approximately 95.23% of successful authentication events in this search.

No Type 3 (Network) or Type 10 (Remote Interactive) successful logons were observed in this search.

![Logon Types](screenshots/08_logon_types.webp)

### Step 9: Caller Process Path Validation

Investigated the executable associated with the failed logon event.

**Caller Process:**

```text
AsusSoftwareManager.exe
```

**Process Path:**

```text
C:\Windows\System32\DriverStore\FileRepository\asussci2.inf_amd64_01a5341a45b84f7d\ASUSSoftwareManager\AsusSoftwareManager.exe
```

Verified the executable's existence using Windows File Explorer.

The executable was present in the Windows DriverStore directory alongside other ASUS software components.

![Process Path](screenshots/09_process_path.webp)

### Step 10: Publisher Certificate Validation

Examined the executable's code-signing certificate to identify the software publisher.

**Certificate Information:**

| Field | Observed Value |
|---|---|
| Publisher | ASUSTeK COMPUTER INC. |
| Certificate Issuer | DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1 |
| Valid From | April 2, 2024 |
| Valid Until | April 2, 2027 |

The certificate identified ASUSTeK COMPUTER INC. as the software publisher.

![Publisher Certificate](screenshots/10_publisher_certificate.webp)

### Step 11: Digital Signature Verification

Examined the Digital Signatures tab in the executable's file properties.

**Findings:**

- ASUSTeK and Microsoft embedded signatures were listed.
- Microsoft catalog signatures were also present.
- SHA-256 was listed as the digest algorithm.

![Digital Signature](screenshots/11_digital_signature.webp)

### Step 12: Signature Details Verification

Examined the ASUSTeK digital signature to verify its validity.

**Findings:**

| Field | Observed Value |
|---|---|
| Signer | ASUSTeK COMPUTER INC. |
| Signature Status | This digital signature is OK |
| Signing Date | September 12, 2026 |
| Verification Method | Windows Digital Signature Details |

Windows confirmed that the ASUSTeK digital signature was valid.

This supported the authenticity and integrity of the inspected executable.

![Signature Details](screenshots/12_signature_details.webp)

## Investigation Summary

| Investigation Area | Finding |
|---|---|
| Authentication Baseline | 1,137 events |
| Successful Logons | 1,136 |
| Failed Logons | 1 |
| Authentication Failure Rate | 0.09% |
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

- Only one failed logon was observed.
- No repeated authentication failure pattern was identified.
- The associated executable was present in the Windows DriverStore directory.
- The software publisher was identified as ASUSTeK COMPUTER INC.
- The ASUSTeK digital signature was confirmed as valid.

Based on the available evidence, the event was classified as a likely benign authentication failure and closed without escalation.

## Investigation Limitations

- Searches were performed using a rolling seven-day time range while new logs were being collected. Therefore, event counts varied between searches.
- The raw Windows event timestamp and Splunk display timestamp differed by five hours and thirty minutes. Timezone settings require verification before detailed timeline correlation.
- A valid digital signature supports executable authenticity but does not independently prove that all process activity is benign.
- The investigation was limited to the available logs from a single Windows endpoint.

## Skills Demonstrated

- Splunk Enterprise
- Search Processing Language (SPL)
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

The investigation identified an isolated failed logon associated with ASUS Software Manager. Process path validation, publisher certificate analysis and digital signature verification supported a likely benign classification.

No brute-force indicators were identified within the reviewed logs. Based on the available evidence, the investigation was closed without escalation.

The project highlights the importance of investigating authentication failures using contextual evidence rather than treating every failed logon as a security incident.

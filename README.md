# AWSRaid – AWS CloudTrail Security Investigation with Splunk

<p align="center">
  <img src="https://img.shields.io/badge/Platform-AWS-orange?logo=amazonaws" />
  <img src="https://img.shields.io/badge/SIEM-Splunk-green?logo=splunk" />
  <img src="https://img.shields.io/badge/Log%20Source-CloudTrail-blue" />
  <img src="https://img.shields.io/badge/Focus-Blue%20Team-red" />
  <img src="https://img.shields.io/badge/Status-Completed-success" />
</p>

## Overview

This repository documents my completed **AWSRaid Blue Team CTF challenge** from CyberDefenders, focusing on AWS CloudTrail log analysis and security investigations using Splunk.

The lab involved investigating suspicious AWS account activities, identifying potential unauthorized access, analyzing security configuration changes, and detecting persistence-related activities through AWS API event logs.

The objective was to develop practical cloud security monitoring and incident investigation skills by analyzing AWS CloudTrail events using Splunk Search Processing Language (SPL).

**Lab:** [AWSRaid – CyberDefenders](https://cyberdefenders.org/blueteam-ctf-challenges/awsraid/)

**Platform:** AWS  
**SIEM:** Splunk  
**Log Source:** AWS CloudTrail  
**Investigation Type:** Cloud Security Monitoring and Incident Response

---

## Objectives

- Understand AWS CloudTrail and its role in cloud security monitoring.
- Analyze AWS API activity using Splunk.
- Identify suspicious authentication and console login activities.
- Investigate potential unauthorized access.
- Detect suspicious S3 bucket security configuration changes.
- Identify unauthorized IAM user creation.
- Investigate IAM group membership modifications.
- Establish activity timelines and assess potential security impact.

---

## Tools and Technologies

| Tool / Technology | Purpose |
|---|---|
| AWS CloudTrail | AWS API activity logging |
| Splunk Enterprise | SIEM and log investigation |
| SPL | Searching, filtering and correlating events |
| AWS IAM | Identity and access management analysis |
| Amazon S3 | Investigating storage access and security configurations |

---

## Investigation 1: AWS CloudTrail Log Analysis

AWS CloudTrail records API activities performed by AWS users, roles and services.

These records provide visibility into:

- Who performed an action.
- What API operation was executed.
- When the activity occurred.
- Source IP address.
- AWS resource involved.
- Whether the API request succeeded or failed.

**Initial Splunk search:**

```spl
index="aws_cloudtrail"
```

This search retrieves AWS CloudTrail events for the available dataset and establishes the baseline for further investigation.

---

## Investigation 2: Identifying Unauthorized Access

The investigation focused on identifying suspicious authentication activities and potential compromised AWS accounts.

### Step 1: Identify sign-in events

```spl
index="aws_cloudtrail"
eventSource="signin.amazonaws.com"
```

**Purpose:** Isolate AWS authentication-related events.

### Step 2: Identify failed console logins

```spl
index="aws_cloudtrail"
"responseElements.ConsoleLogin"=Failure
```

**Purpose:** Identify failed AWS Management Console login attempts that could indicate suspicious authentication activity.

### Step 3: Investigate S3 object access

```spl
index="aws_cloudtrail"
eventName="GetObject"
```

**Purpose:** Identify S3 object retrieval operations and investigate potential unauthorized access to stored data.

### Investigation considerations

- Identify the account associated with suspicious activity.
- Review source IP addresses and user identities.
- Examine timestamps and authentication patterns.
- Identify accessed S3 buckets and objects.
- Establish a timeline of potentially unauthorized actions.
- Assess the sensitivity and potential impact of accessed resources.

---

## Investigation 3: Detecting S3 Security Configuration Changes

Misconfigured S3 bucket permissions can expose sensitive information to unauthorized users.

One important CloudTrail event is:

`PutBucketPublicAccessBlock`

### Splunk query

```spl
index="aws_cloudtrail"
eventName="PutBucketPublicAccessBlock"
```

**Purpose:** Identify changes to S3 Block Public Access configurations.

### Investigation approach

1. Search for `PutBucketPublicAccessBlock` events.
2. Identify the IAM user or role responsible.
3. Review the source IP address.
4. Inspect the request parameters and response.
5. Determine which S3 bucket was affected.
6. Evaluate whether the configuration change weakened the bucket's security posture.

**Security significance:** Unauthorized modifications to S3 public access settings may increase the risk of sensitive data exposure.

Note: A `PutBucketPublicAccessBlock` event indicates a configuration change; inspect the actual request parameters to determine whether public access protections were enabled or disabled.

---

## Investigation 4: Detecting Unauthorized IAM User Creation

Attackers who compromise AWS accounts may create additional IAM users to establish persistence.

### Splunk query

```spl
index="aws_cloudtrail"
eventName="CreateUser"
```

**Purpose:** Identify IAM user creation activities.

### Investigation approach

- Identify newly created IAM users.
- Determine which principal created the account.
- Review the source IP address.
- Examine the event timestamp.
- Determine whether the creation was authorized.
- Investigate subsequent activities performed by the newly created user.

**Security significance:** Unauthorized IAM user creation can allow an attacker to maintain access to an AWS environment.

---

## Investigation 5: Detecting Unauthorized IAM Group Modifications

Attackers may add users to privileged IAM groups to obtain additional permissions.

### Splunk query

```spl
index="aws_cloudtrail"
eventName="AddUserToGroup"
```

**Purpose:** Detect IAM group membership modifications.

### Investigation approach

- Identify the user added to the group.
- Identify the IAM group involved.
- Determine which principal performed the modification.
- Review the associated timestamp and source IP.
- Assess the permissions granted through group membership.
- Investigate whether the modification was authorized.

**Security significance:** Unauthorized group membership changes can result in privilege escalation and expanded access to AWS resources.

---

## Key Security Events Investigated

| CloudTrail Event | Security Investigation |
|---|---|
| ConsoleLogin | Authentication activity |
| GetObject | S3 object access |
| PutBucketPublicAccessBlock | S3 security configuration changes |
| CreateUser | IAM user creation |
| AddUserToGroup | IAM group membership changes |

---

## Security Analyst Investigation Methodology

The lab followed a practical cloud incident investigation workflow:

1. **Log Collection:** Identify relevant AWS CloudTrail records in Splunk.
2. **Initial Search:** Review the available events and establish the investigation scope.
3. **Event Filtering:** Isolate authentication, S3 and IAM-related activities.
4. **Suspicious Activity Detection:** Identify unusual or potentially unauthorized operations.
5. **Event Correlation:** Examine user identities, source IP addresses, timestamps and API operations.
6. **Timeline Analysis:** Establish the sequence of activities.
7. **Impact Assessment:** Evaluate potential exposure, privilege escalation and persistence.
8. **Documentation:** Record investigation findings and relevant evidence.

---

## Skills Practiced

- AWS CloudTrail log analysis
- Splunk Enterprise and SPL queries
- SIEM-based security investigations
- AWS authentication monitoring
- IAM security monitoring
- S3 security configuration analysis
- Suspicious API activity detection
- Cloud incident investigation
- Security event correlation
- Threat detection and investigation methodology

---

## Lab Completion

**Status:** Completed

This hands-on challenge strengthened my understanding of AWS security monitoring and SIEM-based investigations, particularly how CloudTrail logs can be used to identify suspicious authentication attempts, investigate storage access, detect security configuration changes, and monitor IAM-related activities.

The exercises provided practical exposure to cloud-focused Blue Team investigation techniques using Splunk.

---

## References

- [CyberDefenders – AWSRaid Challenge](https://cyberdefenders.org/blueteam-ctf-challenges/awsraid/)
- [AWS CloudTrail Documentation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html)
- [AWS IAM Documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html)
- [Amazon S3 Security Best Practices](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)
- [Splunk Search Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)

---

**Disclaimer:** This repository is intended for educational and defensive cybersecurity purposes. All investigations were conducted within the authorized CyberDefenders training environment.

#AWS #CloudSecurity #AWSCloudTrail #Splunk #SIEM #BlueTeam #SOCAnalyst #IncidentResponse #ThreatDetection #CyberSecurity

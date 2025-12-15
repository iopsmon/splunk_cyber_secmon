# Asset Owners & RACI Matrix Framework

## Overview

The Asset Owners & RACI Matrix is a critical component of an effective Security Operations Center (SOC) and incident response capability. This framework provides a centralized repository of asset ownership information, contact details, and responsibility assignments following the RACI model (Responsible, Accountable, Consulted, Informed).

This system ensures that during security incidents, SOC analysts can quickly identify the right people to contact, understand asset criticality, and escalate appropriately based on business impact.

---

## Why This is Important

### 1. **Speed is Critical in Incident Response**

During a security incident, every minute counts. The Asset Owners & RACI Matrix eliminates the time wasted asking:
- "Who owns this server?"
- "Who should I call about this database?"
- "What's the escalation path for this application?"

**Without this framework:** Analysts waste 15-30 minutes per incident searching for contacts in emails, documentation, or asking colleagues.

**With this framework:** Contact information is available in seconds through the dashboard or automated alert enrichment.

### 2. **Clear Accountability and Ownership**

The RACI model provides unambiguous role definitions:
- **Responsible (R)**: The person who does the work to complete the task
- **Accountable (A)**: The person ultimately answerable for the correct completion (only one person)
- **Consulted (C)**: People whose opinions are sought and with whom there is two-way communication
- **Informed (I)**: People who are kept up-to-date on progress

This clarity is essential during high-stress incidents when decisions need to be made quickly.

### 3. **Business Context for Security Analysts**

SOC analysts are technical experts but may not understand the business context of every asset. This framework provides:
- **Business Criticality**: Is this a critical production system or a test environment?
- **Department Ownership**: Which business unit depends on this asset?
- **Compliance Scope**: Is this asset in scope for PCI-DSS, GDPR, or other regulations?
- **Impact Assessment**: What's the business impact if this asset is compromised?

This context enables better prioritization and more informed decision-making.

### 4. **Compliance and Audit Requirements**

Many regulatory frameworks require organizations to maintain:
- Asset inventories with ownership information
- Clear accountability for data protection
- Documented escalation procedures
- Evidence of proper data governance

**Compliance frameworks that require this:**
- ISO 27001: Asset management (A.8.1)
- PCI-DSS: System and network documentation (Requirement 2.4)
- SOC 2: Asset management and incident response procedures
- GDPR: Data controller and processor identification
- NIST CSF: Asset management (ID.AM)

### 5. **Enables Automation and Integration**

The lookup table can be integrated with:
- **SIEM Alerts**: Automatically enrich alerts with owner contact info
- **SOAR Playbooks**: Auto-assign tickets to the correct owner
- **Ticketing Systems**: Auto-populate incident tickets with contacts
- **Communication Tools**: Trigger notifications to the right people
- **Metrics and Reporting**: Track incidents by owner, department, or asset type

---

## How This Should Be Used

### **Daily Operations**

#### **For SOC Analysts:**
1. **Alert Triage**
   - When an alert fires, immediately check asset criticality
   - Understand if it's production or test/dev
   - Know who to contact if escalation is needed

2. **Incident Investigation**
   - Reference owner information to understand asset context
   - Contact technical owners for technical questions
   - Contact data owners for business impact questions

3. **Escalation**
   - Use escalation contact info for high-severity incidents
   - Follow the RACI model to know who needs to be informed
   - Document who was contacted and when

#### **For Incident Response Teams:**
1. **Incident Coordination**
   - Quickly assemble the right team based on affected assets
   - Know who has authority to make decisions (Accountable)
   - Understand who needs to be kept informed

2. **Communication**
   - Use contact information to establish communication channels
   - Notify stakeholders based on their RACI role
   - Document all communications in the incident timeline

3. **Post-Incident Review**
   - Verify if contact information was accurate and up-to-date
   - Identify any gaps in ownership assignments
   - Update the lookup based on lessons learned

#### **For Security Leadership:**
1. **Risk Assessment**
   - Understand critical asset distribution
   - Identify assets without clear ownership
   - Assess coverage and gaps

2. **Resource Planning**
   - See which owners manage many critical assets
   - Identify potential single points of failure
   - Balance workload across teams

3. **Reporting**
   - Generate ownership reports for auditors
   - Track incident metrics by owner or department
   - Demonstrate governance and accountability

---

## Dashboard Usage Guide

### **Filter Controls**

The dashboard provides powerful filtering capabilities to help you find information quickly:

1. **Category Filter**
   - Focus on specific technology types (Application, Database, Network, etc.)
   - Example: "Show me all database servers"

2. **Environment Filter**
   - Separate production from test/development
   - Example: "Show me only production assets"

3. **Criticality Filter**
   - Focus on high-impact assets
   - Example: "Show me all critical assets"

4. **Department Filter**
   - View assets by business unit
   - Example: "Show me all Finance department assets"

5. **Text Search**
   - Search by asset name, owner name, or email
   - Example: "Find all assets owned by Sarah Mitchell"

### **Dashboard Panels Explained**

#### **Header Statistics**
- **Total Assets**: Quick count of assets matching your filters
- **Critical Assets**: Number of business-critical assets (highest priority)
- **Production Assets**: Assets in production environment (live systems)
- **Unique Data Owners**: How many different people own data across assets

**Use case:** During a major incident, quickly assess scope - "We have 15 critical production assets affected"

#### **Visual Analytics Panels**

**Assets by Category**
- See distribution of asset types
- Identifies if certain categories dominate (e.g., many databases vs few network devices)
- Helps with resource planning and coverage assessment

**Assets by Business Criticality**
- Visual representation of risk exposure
- Should have fewer critical assets than low priority
- Helps prioritize security efforts

**Assets by Environment**
- Shows production vs non-production ratio
- Helps assess production coverage
- Useful for change management

**Assets by Department**
- Shows which business units have most assets
- Helps understand organizational dependencies
- Useful for targeted security training

#### **Ownership Analysis Tables**

**Assets by Data Owner**
- Shows workload distribution
- Highlights owners with many critical assets
- Identifies potential single points of failure
- Use case: "Sarah Mitchell owns 5 critical assets - we need backup contacts"

**Assets by Technical Owner**
- Same as data owner but for technical responsibility
- Helps balance technical support workload
- Identifies subject matter experts

#### **Quick Reference Tables**

**Critical Assets - Quick Reference**
- **Most important panel for incident response**
- Shows only critical assets with full contact details
- Should be bookmarked by all SOC analysts
- Use case: "PROD-DB-01 is compromised - who do I call RIGHT NOW?"

**Complete Asset Directory**
- Full RACI details for all assets
- Use for detailed investigation and planning
- Sortable and filterable
- Export for offline reference or audits

**Contact Directory by Department**
- Escalation contacts organized by department
- Useful for broader incidents affecting multiple assets
- Quick reference for department-level escalations

---

## Integration with SIEM Alerts

One of the most powerful features is integrating this lookup with your detection alerts. Here's how:

### **Automatic Alert Enrichment**

Add this to your alert SPL to automatically include owner information:

```spl
index=notable
| lookup iops_assets_owners_raci asset_name as src_entity OUTPUT data_owner, data_owner_email, technical_owner, technical_owner_email, business_criticality, escalation_contact, escalation_email, department
| table _time, alert_name, src_entity, data_owner, data_owner_email, business_criticality, escalation_contact
```

### **Benefits of Enrichment:**
1. **Context at a Glance**: Analysts see owner info immediately in the alert
2. **Faster Triage**: Business criticality helps prioritize
3. **One-Click Contact**: Email addresses are right there
4. **Automatic Assignment**: Can auto-assign tickets to owners
5. **Better Metrics**: Track incidents by owner, department, or criticality

### **Example Enriched Alert:**

```
Alert: Suspicious Scheduled Task Creation
Asset: PROD-WEB-01
Criticality: Critical
Data Owner: Sarah Mitchell (sarah.mitchell@iopsmon.com)
Technical Owner: James Thompson (james.thompson@iopsmon.com)
Escalation: Michael Foster (michael.foster@iopsmon.com)
Department: E-Commerce
```

The analyst immediately knows:
- This is a critical production web server
- Who owns the data and technical aspects
- Who to escalate to if needed
- Which business unit is impacted

---

## Maintaining the Asset Inventory

### **Update Frequency**

The asset inventory should be reviewed and updated regularly:

| Update Type | Frequency | Responsible |
|-------------|-----------|-------------|
| New Asset Registration | Immediately upon deployment | Asset Owner / IT Operations |
| Owner Changes | Within 48 hours of change | Previous Owner / Manager |
| Quarterly Review | Every 3 months | Security Team + Asset Owners |
| Decommission Updates | Immediately upon retirement | IT Operations |
| Contact Info Updates | Within 24 hours of change | Individual / HR |

### **Change Management Process**

**When to Update:**
1. **New Assets Deployed**
   - Add to inventory before going to production
   - Assign owners and RACI roles
   - Set appropriate criticality level

2. **Personnel Changes**
   - Employee leaves: Reassign ownership immediately
   - Role changes: Update technical/data owner assignments
   - Department transfers: Update department field

3. **Asset Changes**
   - Environment promotion (Test → Production): Update environment and criticality
   - Decommission: Mark as inactive or remove from inventory
   - Criticality changes: Update based on business impact assessments

4. **Organizational Changes**
   - Mergers/acquisitions: Integrate new assets
   - Department restructuring: Update ownership assignments
   - Contact info changes: Update emails and phone numbers

### **Data Quality Checks**

Run these checks quarterly:

```spl
| inputlookup iops_assets_owners_raci
| eval missing_data_owner=if(isnull(data_owner) OR data_owner="", "Yes", "No")
| eval missing_tech_owner=if(isnull(technical_owner) OR technical_owner="", "Yes", "No")
| eval missing_criticality=if(isnull(business_criticality) OR business_criticality="", "Yes", "No")
| eval missing_escalation=if(isnull(escalation_contact) OR escalation_contact="", "Yes", "No")
| where missing_data_owner="Yes" OR missing_tech_owner="Yes" OR missing_criticality="Yes" OR missing_escalation="Yes"
| table asset_name, missing_data_owner, missing_tech_owner, missing_criticality, missing_escalation
```

**Action items from quality checks:**
- Assets with missing owners: Assign immediately
- Missing criticality: Conduct business impact assessment
- Missing escalation: Define escalation paths
- Outdated contacts: Verify and update

---

## RACI Model Deep Dive

Understanding RACI roles is critical for effective incident response:

### **Responsible (R) - The Doer**
- Person who performs the work
- Multiple people can be responsible
- **For technical assets**: Usually the system administrator or engineer
- **During incidents**: The person who investigates and remediates

**Example:** James Thompson is responsible for PROD-WEB-01 maintenance and patching

### **Accountable (A) - The Owner**
- Person ultimately answerable for the task
- **Only ONE person can be accountable**
- Has authority to make decisions
- **For data assets**: Usually the business data owner
- **During incidents**: Approves major decisions (e.g., taking system offline)

**Example:** Sarah Mitchell is accountable for PROD-WEB-01 as the e-commerce business owner

### **Consulted (C) - The Advisor**
- People whose input is sought
- Two-way communication
- Subject matter experts
- **During incidents**: Technical teams, security teams, legal

**Example:** David Richards (Security Team) is consulted for security decisions about PROD-WEB-01

### **Informed (I) - The Stakeholder**
- People kept up-to-date
- One-way communication
- Need to know but don't contribute directly
- **During incidents**: Management, affected users, dependent teams

**Example:** IT Operations Team is informed about changes to PROD-WEB-01

### **RACI Matrix Example for Incident Response**

| Activity | SOC Analyst | Asset Owner | Security Manager | CISO | IT Operations |
|----------|-------------|-------------|------------------|------|---------------|
| Initial Detection | R | I | I | I | I |
| Alert Triage | R | C | A | I | I |
| Investigation | R | C | I | I | C |
| Containment Decision | C | A | R | C | C |
| Remediation | C | R | I | I | R |
| Communication | C | R | A | I | I |
| Post-Incident Review | C | C | R | A | I |

---

## Best Practices

### **Do's:**

✅ **Update immediately when personnel change**
- Don't wait for quarterly reviews
- Reassign ownership within 24-48 hours
- Verify contact information works

✅ **Assign ownership BEFORE assets go to production**
- Include in deployment checklist
- No asset should be "unowned"
- Get sign-off from owners

✅ **Use the dashboard daily in SOC operations**
- Train all analysts on how to use it
- Include in onboarding for new SOC members
- Reference in incident response procedures

✅ **Integrate with automated alerting**
- Enrich SIEM alerts with owner info
- Auto-assign tickets to owners
- Reduce manual lookup time

✅ **Test escalation contacts regularly**
- Quarterly test of critical asset contacts
- Verify phone numbers and emails work
- Ensure people know they're listed as escalation contacts

✅ **Document asset criticality properly**
- Base on business impact assessments
- Review annually or when business changes
- Get business owner sign-off on criticality

✅ **Keep RACI assignments realistic**
- One person accountable per asset
- Don't over-assign consulted/informed
- Ensure people understand their roles

### **Don'ts:**

❌ **Don't leave assets without owners**
- Every asset needs a data owner
- Every asset needs a technical owner
- "TBD" or "Unknown" is not acceptable

❌ **Don't assign multiple accountable parties**
- RACI model allows only ONE accountable person
- Multiple accountable = no accountability
- If unclear, escalate to management for clarity

❌ **Don't neglect non-production environments**
- Test and dev systems need owners too
- Can be compromised and used as pivot points
- May contain production data copies

❌ **Don't rely on outdated information**
- Stale contact info = failed incident response
- Regular validation is essential
- Build validation into quarterly processes

❌ **Don't set everything as "Critical"**
- Criticality inflation reduces its value
- Use objective criteria for criticality
- If everything is critical, nothing is critical

❌ **Don't forget about cloud assets**
- Cloud resources need owners just like on-prem
- Include SaaS applications
- Track multi-cloud environments

❌ **Don't store sensitive info in the lookup**
- No passwords or API keys
- No personal phone numbers (use work contacts)
- Follow data privacy regulations

---

## Incident Response Workflow Using RACI

### **Scenario: Ransomware Detection on PROD-DB-01**

**Step 1: Alert Fires (Automated)**
```
Alert: Ransomware Activity Detected
Asset: PROD-DB-01
Criticality: Critical
Data Owner: Emily Watson (emily.watson@iopsmon.com)
Technical Owner: Robert Clarke (robert.clarke@iopsmon.com)
Escalation: Andrew Bennett (andrew.bennett@iopsmon.com)
Department: Finance
```

**Step 2: SOC Analyst Actions (Responsible)**
1. Verify alert validity
2. Check dashboard for asset details
3. Note: Critical production financial database (PCI-DSS scope)
4. Initiate incident response playbook

**Step 3: Initial Communication (Informed)**
- Notify Technical Owner (Robert Clarke) - needs technical details
- Notify Data Owner (Emily Watson) - needs business impact assessment
- Alert Escalation Contact (Andrew Bennett) - critical incident

**Step 4: Containment Decision (Accountable)**
- Emily Watson (Data Owner) = Accountable for decision
- Decision: Isolate database to prevent spread
- Authority: Emily approves taking system offline
- Robert Clarke (Technical Owner) = Responsible for isolation

**Step 5: Consultation (Consulted)**
- DBA Team: Technical guidance on backup restoration
- Security Team: Forensics and investigation support
- Legal Team: Notification requirements (PCI-DSS breach?)

**Step 6: Stakeholder Communication (Informed)**
- Finance Department: System unavailable
- IT Operations: Network isolation in place
- Management: Critical incident in progress

**Step 7: Resolution**
- Technical Owner (Robert): Responsible for restoration
- Data Owner (Emily): Accountable for validation and approval
- Security Team: Consulted on security hardening
- All Stakeholders: Informed of restoration timeline

### **Key Takeaways from Scenario:**
- RACI clarity prevented confusion during high-stress incident
- Contact information enabled immediate response
- Business criticality drove aggressive containment
- Clear accountability ensured proper decision authority

---

## Integration with Other Security Tools

### **SOAR (Security Orchestration, Automation, and Response)**

Integrate the lookup with SOAR playbooks:

```python
# Pseudo-code for SOAR integration
asset_name = get_alert_field("src_entity")
owner_info = lookup_splunk("iops_assets_owners_raci", asset_name)

if owner_info["business_criticality"] == "Critical":
    create_ticket(priority="P1", assignee=owner_info["technical_owner_email"])
    send_notification(to=owner_info["escalation_email"], 
                     message="Critical incident on " + asset_name)
else:
    create_ticket(priority="P3", assignee=owner_info["technical_owner_email"])
```

### **Ticketing Systems (ServiceNow, Jira, etc.)**

Auto-populate incident tickets:
- **Assignment**: Technical owner
- **Watchers**: Data owner, escalation contact
- **Priority**: Based on business criticality
- **Affected Department**: From lookup
- **Configuration Item**: Asset name

### **Communication Platforms (Slack, Teams)**

Create automated notifications:
```
🚨 Security Alert: Suspicious Activity
Asset: PROD-WEB-01
Severity: High
Owner: @sarah.mitchell
Tech Contact: @james.thompson
Incident Ticket: INC-12345
Dashboard: [link]
```

### **Asset Management (CMDB)**

Bi-directional sync:
- CMDB is source of truth for asset inventory
- Sync ownership and contact info to Splunk
- Update CMDB with security classifications from Splunk
- Maintain consistency across platforms

---

## Reporting and Metrics

### **Key Metrics to Track**

1. **Ownership Coverage**
   - % of assets with assigned data owners
   - % of assets with assigned technical owners
   - % of critical assets with escalation contacts
   - **Target**: 100% for critical assets, 95%+ overall

2. **Response Time Impact**
   - Average time to contact owner during incidents
   - Before RACI framework vs after
   - **Target**: Contact owner within 5 minutes

3. **Ownership Distribution**
   - Number of assets per owner
   - Identify over-burdened owners
   - **Target**: No single owner with >10 critical assets

4. **Data Quality**
   - % of records with complete information
   - % of outdated contact information
   - **Target**: 98%+ complete and accurate

5. **Incident Metrics by Owner**
   - Incidents per owner/department
   - Resolution time by owner
   - Useful for identifying security hygiene issues

### **Sample Reports**

**Monthly Ownership Report**
```spl
| inputlookup iops_assets_owners_raci
| stats count as total_assets, 
        count(eval(business_criticality="Critical")) as critical,
        count(eval(environment="Production")) as production
        by data_owner, department
| sort -critical
```

**Data Quality Report**
```spl
| inputlookup iops_assets_owners_raci
| eval complete_record=if(isnotnull(data_owner) AND 
                          isnotnull(technical_owner) AND 
                          isnotnull(business_criticality) AND
                          isnotnull(escalation_contact), 
                          "Complete", "Incomplete")
| stats count by complete_record
| eval pct=round(count/total*100, 2)
```

**Incident Response Effectiveness**
```spl
index=notable
| lookup iops_assets_owners_raci asset_name as src_entity OUTPUT business_criticality, data_owner
| stats avg(resolution_time) as avg_time by business_criticality, data_owner
| where avg_time > 60
| sort -avg_time
```

---

## Audit and Compliance

### **Audit Evidence**

This framework provides evidence for audit requirements:

**ISO 27001 - A.8.1 Asset Management**
- Asset inventory with ownership: ✓
- Asset classification: ✓
- Acceptable use policies per asset: ✓

**PCI-DSS - Requirement 2.4**
- System inventory maintained: ✓
- System owners identified: ✓
- Security configurations documented: ✓

**SOC 2 - CC6.1 Logical and Physical Access**
- System owners identified: ✓
- Access approval authority defined: ✓
- Asset classification maintained: ✓

**GDPR - Article 30**
- Data controller identification: ✓
- Data processing records: ✓
- Data owner accountability: ✓

### **Audit Preparation**

When preparing for audits:

1. **Export Full Inventory**
   ```spl
   | inputlookup iops_assets_owners_raci
   | outputlookup asset_inventory_audit_2025.csv
   ```

2. **Demonstrate Coverage**
   - Show % of critical assets with owners
   - Evidence of regular updates (change log)
   - Validation testing records

3. **Show Integration**
   - SIEM alert enrichment
   - Incident response procedures reference
   - Automated workflows using the data

4. **Document Processes**
   - Update procedures
   - Quarterly review process
   - Owner notification and acceptance records

---

## Training and Awareness

### **For SOC Analysts**

**Training Topics:**
1. How to access the dashboard
2. How to search for asset information
3. Understanding RACI roles
4. When to escalate to data owner vs technical owner vs escalation contact
5. How to interpret business criticality
6. Practice scenarios using the dashboard

**Hands-On Exercises:**
- "An alert fires on PROD-DB-01 at 2 AM. Who do you call?"
- "You need to take PROD-WEB-01 offline. Who approves?"
- "Find all critical assets owned by the Finance department"

### **For Asset Owners**

**Training Topics:**
1. Your responsibilities as data/technical owner
2. What RACI means for you
3. How to update your contact information
4. What to expect during incidents
5. Your role in quarterly reviews

**Communication to Owners:**
```
Dear [Owner],

You have been assigned as the [Data Owner / Technical Owner] for the following assets:
- PROD-WEB-01
- PROD-WEB-02

Your responsibilities include:
✓ Maintaining accurate contact information
✓ Being available for incident escalations
✓ Approving major changes or decisions affecting these assets
✓ Participating in quarterly asset reviews

Your information is stored in our Asset Owners & RACI Matrix and will be used by the SOC during security incidents.

Questions? Contact: security@iopsmon.com
```

---

## Future Enhancements

### **Potential Improvements**

1. **Automated Discovery**
   - Integrate with asset discovery tools
   - Auto-populate from CMDB
   - Sync with cloud provider APIs

2. **Contact Verification**
   - Automated quarterly email verification
   - Phone number validation
   - Out-of-office detection during incidents

3. **Dependency Mapping**
   - Link related assets (app + database + network)
   - Show impact radius of incidents
   - Visualize service dependencies

4. **On-Call Schedules**
   - Integrate with PagerDuty/Opsgenie
   - Show current on-call person
   - Automatic escalation based on schedules

5. **Skills Matrix**
   - Track technical owner expertise
   - Route incidents to specialists
   - Identify training needs

6. **Mobile Access**
   - Mobile-friendly dashboard
   - Quick contact lookup app
   - Push notifications for critical assets

7. **Advanced Analytics**
   - Predict incident impact based on asset relationships
   - Recommend ownership assignments based on incident history
   - Anomaly detection for unusual access to assets

---

## Troubleshooting

### **Common Issues**

**Problem: Dashboard shows no data**
- Verify lookup file uploaded correctly
- Check lookup definition name: `iops_assets_owners_raci`
- Confirm lookup permissions (global or app-level)
- Test with: `| inputlookup iops_assets_owners_raci | head 10`

**Problem: Contact information is outdated**
- Implement quarterly verification process
- Add update date field to track freshness
- Send automated reminders to owners

**Problem: Too many people listed as "Accountable"**
- Review RACI training with owners
- RACI only allows ONE accountable person
- Clarify decision authority with management

**Problem: Alerts not enriching with owner data**
- Check field name mapping (src_entity vs asset_name)
- Verify lookup is case-sensitive match
- Test enrichment query separately

**Problem: Dashboard performance slow**
- Add summary indexing for large datasets
- Optimize SPL queries with tstats where possible
- Consider scheduled reports for static views

---

## Conclusion

The Asset Owners & RACI Matrix is more than just a contact list—it's a critical operational tool that:

✓ Accelerates incident response  
✓ Provides business context for security decisions  
✓ Ensures accountability and clear ownership  
✓ Supports compliance and audit requirements  
✓ Enables automation and integration  
✓ Improves communication during incidents  

**Success is measured by:**
- Reduced time to contact owners during incidents
- Improved decision-making quality
- Higher audit scores for asset management
- Increased SOC efficiency
- Better stakeholder satisfaction

**Remember:** This framework is only as good as the data within it. Regular maintenance, validation, and updates are essential to keep it valuable and trusted by the SOC.

---

## Quick Reference

### **Emergency Use**
```
1. Go to: Asset Owners & RACI Dashboard
2. Filter by: Critical + Production
3. Search: Asset name from alert
4. Contact: Escalation contact for immediate response
5. Notify: Data owner and technical owner
6. Update: Incident ticket with all contacts
```

### **Key Contacts for Framework**
- **Framework Owner**: Security Team Lead
- **Update Requests**: security@iopsmon.com
- **Technical Issues**: SOC Team
- **Audit Questions**: Compliance Team

---

**Document Version:** 1.0  
**Last Updated:** November 2025  
**Next Review:** February 2026  
**Owner:** Security Operations Team

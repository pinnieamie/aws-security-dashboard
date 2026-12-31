# Trailwatch · AWS Security Monitoring Dashboard

An offline investigation exercise using 50 synthetic CloudTrail-style records. Python identifies six alerts and generates an interactive HTML report. The dashboard runs without an AWS account, network access or third-party packages.

![Trailwatch showing the six simulated alerts](preview.png)

## Try a two-minute investigation

1. Download the project, extract it and open **Dashboard.html** in a browser.
2. Select **Medium priority** and open the 08:36 alert. Expand the JSON evidence. Three failed sign-ins for Mali came from the same IP within five minutes.
3. Click **Mark reviewed**, choose **All events** and search for **mali**. The fourth failure at 08:37 did not trigger another alert. A successful login followed at 08:49. You would need more evidence to decide who signed in.
4. Reset the filters. Choose **High priority**, select **S3** and open a finding. The access setting is a reason to investigate. It cannot establish effective public access by itself.
5. Export the filtered rows as CSV. Review decisions last until the page is refreshed. The chart and card totals always cover the full sample.

## How the rules work

| Priority | Trigger | Scope |
| --- | --- | --- |
| Medium | Third failed ConsoleLogin in a rolling five-minute window | Same IAM username and IP, inclusive threshold |
| High | AttachUserPolicy for the AWS-managed AdministratorAccess policy | No error code, direct user attachments only |
| High | PutBucketAcl with public-read or public-read-write | No error code, canned ACLs only |

Info means no alert rule matched. It does not guarantee safe activity. Priorities are illustrative. The analyzer sorts by timestamp and event ID and skips repeated IDs. A new sign-in alert can fire once the previous five-minute count falls below three.

## Rebuild and test

From this folder with Python 3.11 or newer, run

```sh
python3 -m unittest -v
python3 monitor.py
```

The generator reads events.json and embeds results in template.html to produce Dashboard.html. Edit the template for UI changes. To test a rule, change one sample public-read value to private, rebuild, and check that the alert count drops from six to five. Restore the fixture before sharing.

## Scope

This exercise uses one fictional account, simplified IAM users and documentation IP addresses. The timeline covers 08:00–13:00 Bangkok time on 31 December 2026. Only use the synthetic fixture and its schema. The report embeds raw events, so keep real account logs out of this demo. No live AWS resources, automatic remediation or geolocation are involved.

Further reading · [AWS console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) · [S3 public access controls](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PublicAccessBlockConfiguration.html)

"""Generate an offline report from synthetic CloudTrail-style records."""
from datetime import datetime, timedelta
from pathlib import Path
import json
from collections import defaultdict

ROOT = Path(__file__).resolve().parent
ADMIN = 'arn:aws:iam::aws:policy/AdministratorAccess'
BASE = datetime.fromisoformat("2026-12-31T01:00:00+00:00")

def sample():
    events = []
    def add(minute, user, service, action, params=None, outcome=None, denied=False):
        record = dict(eventID=f"demo-{len(events)+1:03}", eventTime=(BASE+timedelta(minutes=minute)).isoformat(),
                      userIdentity=dict(type="IAMUser", userName=user),
                      eventSource=service+".amazonaws.com",eventName=action,
                      awsRegion="us-east-1" if service in ("signin","iam") else "ap-southeast-1",
                      sourceIPAddress="192.0.2."+str(10+len(user)),
                      requestParameters=params, responseElements=outcome)
        if denied:
            record["errorCode"]="AccessDenied"
        events.append(record)
    for i in range(36):
        service, action = [('ec2','DescribeInstances'),('s3','ListBuckets'),('iam','ListUsers')][i%3]
        add(8*i+i%5,['kai','mali','noah','nina'][i%4],service,action)
    for minute in [33,35,36,37,124,125,127]:
        add(minute,'mali' if minute<60 else 'kai','signin','ConsoleLogin',outcome={'ConsoleLogin':'Failure'})
    add(49,'mali','signin','ConsoleLogin',outcome={'ConsoleLogin':'Success'})
    add(62,'noah','iam','AttachUserPolicy',dict(userName='nina',policyArn=ADMIN),denied=True)
    add(88,'nina','s3','PutBucketAcl',{'bucketName':'demo-media','x-amz-acl':'public-read'})
    add(169,'noah','iam','AttachUserPolicy',dict(userName='kai',policyArn=ADMIN))
    add(212,'kai','signin','ConsoleLogin',outcome={'ConsoleLogin':'Success'})
    add(235,'mali','s3','PutBucketAcl',{'bucketName':'demo-reports','x-amz-acl':'public-read-write'})
    add(271,'nina','iam','AttachUserPolicy',dict(userName='mali',policyArn=ADMIN))
    return sorted(events,key=lambda e:e['eventTime'])

def analyze(events):
    failures = defaultdict(list)
    seen, rows = set(), []
    for e in sorted(events,key=lambda e:(datetime.fromisoformat(e['eventTime']),e['eventID'])):
        if e['eventID'] in seen:
            continue
        seen.add(e['eventID'])
        t=datetime.fromisoformat(e['eventTime'])
        actor=e['userIdentity']['userName']
        key=(actor,e['sourceIPAddress'])
        svc=e['eventSource'].split('.')[0]
        action=e['eventName']
        p=e.get('requestParameters') or {}
        risk,title,detail,next_step='Info',action,'No demo rule matched this event.','Use the event as context when reviewing nearby activity.'
        evidence=[e['eventID']]
        if (svc,action)==('signin','ConsoleLogin') and (e.get('responseElements') or {}).get('ConsoleLogin')=='Failure':
            recent=[item for item in failures[key] if t-item[0]<=timedelta(minutes=5)]
            recent.append((t,e['eventID']))
            failures[key]=recent
            title='Failed sign-in'
            detail='A console sign-in failed. The alert threshold is three failures within five minutes.'
            if len(recent)==3:
                risk,title='Medium','Repeated sign-in failures'
                detail=f'Three failures for {actor} from the same IP within five minutes. The third event triggers the alert.'
                evidence=[item[1] for item in recent]
                next_step='Check for a later successful sign-in and confirm the activity with the account owner.'
            elif len(recent)>3:
                detail='Another failure in an active sequence. No duplicate alert was generated.'
        elif e.get('errorCode'):
            title='Request denied'
            detail='The request failed. No change is inferred.'
        elif (svc,action)==('iam','AttachUserPolicy') and p.get('policyArn')==ADMIN:
            risk,title='High','Administrator policy attached'
            detail=f"{actor} attached AdministratorAccess to {p['userName']}. Other controls may still limit effective access."
            next_step='Check the approved change record and review whether the recipient needs this level of access.'
        elif (svc,action)==('s3','PutBucketAcl') and p.get('x-amz-acl') in ('public-read','public-read-write'):
            risk,title='High','Public S3 ACL recorded'
            detail=f"{actor} set {p['x-amz-acl']} on {p['bucketName']}. This event alone cannot establish public exposure."
            next_step='Review Block Public Access at the account and bucket levels, then verify the effective permissions.'
        rows.append(dict(raw=e,risk=risk,title=title,detail=detail,next=next_step,evidence=evidence,actor=actor,service=svc))
    return rows

if __name__=='__main__':
    records=json.loads((ROOT/'events.json').read_text())['Records']
    data=json.dumps(analyze(records)).replace('<',r'\u003c')
    (ROOT/'Dashboard.html').write_text((ROOT/'template.html').read_text().replace('/*DATA*/',data))

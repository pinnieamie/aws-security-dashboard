import unittest
from monitor import analyze, sample, BASE, timedelta

class Rules(unittest.TestCase):
    def setUp(self):
        self.events = sample()
        self.failed = [e for e in self.events if (e['responseElements'] or {}).get('ConsoleLogin')=='Failure'][:4]

    def test_sample(self):
        rows=analyze(self.events)
        self.assertEqual(len(rows),50)
        self.assertEqual([sum(r['risk']==x for r in rows) for x in ('High','Medium')],[4,2])

    def test_order_and_replays(self):
        self.assertEqual(analyze(self.events),analyze(self.events[::-1]+self.events))

    def test_denied_admin_request(self):
        e=next(e for e in self.events if e.get('errorCode'))
        self.assertEqual(analyze([e])[0]['risk'],'Info')

    def test_boundary_and_evidence(self):
        self.failed[2]['eventTime']=(BASE+timedelta(minutes=38)).isoformat()
        r=analyze(self.failed[:3])[-1]
        self.assertEqual(r['risk'],'Medium')
        self.assertEqual(len(r['evidence']),3)

    def test_expired_login(self):
        self.failed[2]['eventTime']=(BASE+timedelta(minutes=38,seconds=1)).isoformat()
        self.assertEqual(analyze(self.failed[:3])[-1]['risk'],'Info')

    def test_different_ip(self):
        self.failed[1]['sourceIPAddress']='192.0.2.200'
        self.assertEqual(analyze(self.failed[:3])[-1]['risk'],'Info')

    def test_no_repeat_alert(self):
        self.assertEqual(sum(r['risk']=='Medium' for r in analyze(self.failed)),1)

    def test_private_acl(self):
        e=next(e for e in self.events if e['eventName']=='PutBucketAcl')
        e['requestParameters']['x-amz-acl']='private'
        self.assertEqual(analyze([e])[0]['risk'],'Info')

if __name__=='__main__':
    unittest.main()

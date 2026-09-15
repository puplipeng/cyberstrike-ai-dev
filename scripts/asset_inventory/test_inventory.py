import unittest, datetime as dt, tempfile, pathlib, json
from inventory import hostname, within, normalize_csv, normalize_quake, classify, key, UTC, save, load, assemble

class InventoryTests(unittest.TestCase):
    def test_boundaries(self):
        self.assertTrue(within(hostname('https://a.example.com:443'),'example.com'))
        for h in ['https://example.com.evil.test','https://example.com@evil.test','https://evil.test/?example.com','badexample.com']:
            self.assertFalse(within(hostname(h),'example.com'))
        self.assertEqual(hostname('192.0.2.1'),'')
        self.assertEqual(hostname('hr--example.example.com'),'')
    def test_csv_time_not_launch_date(self):
        a,e=normalize_csv({'host':'test.example.com','匹配主域名':'example.com','端口':'80','IP':'192.0.2.1','公司':'Example','采集时间':'2026-09-09'},2)
        self.assertIsNone(e);self.assertEqual(a['source_time'],'');self.assertTrue(a['protocol_inferred'])
    def test_port_conflict(self):
        a,e=normalize_csv({'host':'https://x.example.com:8443','匹配主域名':'example.com','端口':'443','IP':'192.0.2.1','公司':'Example','采集时间':''},2)
        self.assertIsNone(a)
    def test_quake_domain_root_does_not_create_fake_apex(self):
        a=normalize_quake({'domain':'example.com','service.http.host':'srm.example.com','port':443,'service.name':'http'},'Example','example.com')
        self.assertEqual([x['domain'] for x in a],['srm.example.com']);self.assertEqual(a[0]['protocol'],'https')
        self.assertEqual(normalize_quake({'domain':'example.com','service.http.host':'evil.test','port':443},'Example','example.com'),[])
    def test_priority_and_unknown_age(self):
        now=dt.datetime(2026,9,9,tzinfo=UTC)
        def grade(domain,**kw):return classify({'root':'example.com','domain':domain,'protocol':'https',**kw},now)[0]
        self.assertEqual(grade('test.example.com'),'P1')
        self.assertEqual(grade('contest.example.com'),'P2')
        self.assertEqual(grade('sso-test.example.com'),'P4')
        self.assertEqual(grade('srm.example.com',title='阿里云 Web应用防火墙'),'P3')
        self.assertEqual(grade('img.example.com'),'P3')
        self.assertEqual(grade('test.example.com',source_time='2024-01-01T00:00:00Z'),'P4')
        self.assertEqual(grade('www.example.com',source_time='2026-09-09T00:00:00Z'),'P4')
        self.assertEqual(grade('service.example.com',source_time='2026-09-09T00:00:00Z'),'P1')
        self.assertEqual(grade('test01.example.com'),'P1')
        self.assertEqual(grade('service.example.com',source_time='2030-01-01T00:00:00Z'),'P2')
        self.assertEqual(grade('test.example.com',fanout_suspected=True),'P3')
        self.assertEqual(grade('test.example.com',protocol=''),'P3')
        self.assertEqual(grade('test.example.com',tenant_suspected=True),'P3')
    def test_key_preserves_port_protocol_not_ip(self):
        self.assertEqual(key({'domain':'x.example.com','port':80,'protocol':'http','ip':'192.0.2.1'}),key({'domain':'x.example.com','port':80,'protocol':'http','ip':'192.0.2.2'}))
        self.assertNotEqual(key({'domain':'x.example.com','port':80,'protocol':'http'}),key({'domain':'x.example.com','port':80,'protocol':'https'}))
    def test_assemble_preserves_old_labels_all_ips_and_deduplicates_preferred_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=pathlib.Path(tmp)
            save(out/'manifest.json',{'created_at':'2026-09-09T00:00:00Z','sha256':'abc','roots':{'Example':['example.com']},'company_counts':{'Example':3}})
            common={'company':'Example','root':'example.com','domain':'test.example.com','host':'test.example.com','source':'fofa','source_time':''}
            rows=[{**common,'port':443,'protocol':'https','ip':'192.0.2.1'},{**common,'port':443,'protocol':'https','ip':'192.0.2.2'},{**common,'port':80,'protocol':'http','ip':'192.0.2.1'}]
            (out/'csv-observations.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows),encoding='utf-8')
            save(out/'baseline.json',[{**rows[0],'id':'existing','source':'quake','tags':['手动保留'],'project_id':'project','source_query':'original query','status':'inactive'}])
            assemble(out)
            result=load(out/'merged.json');self.assertEqual(len(result),2)
            old=next(a for a in result if a['port']==443)
            self.assertIn('手动保留',old['tags']);self.assertEqual(old['existing_id'],'existing')
            self.assertEqual(old['status'],'inactive');self.assertEqual(old['priority'],'P4')
            self.assertEqual(old['all_ips'],['192.0.2.1','192.0.2.2'])
            self.assertIn('quake',old['crosscheck_sources']);self.assertIn('fofa',old['crosscheck_sources'])
            before=(out/'merged.json').read_bytes();assemble(out);self.assertEqual(before,(out/'merged.json').read_bytes())
if __name__=='__main__':unittest.main()

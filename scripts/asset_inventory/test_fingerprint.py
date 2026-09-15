import json,unittest,tempfile,pathlib
from unittest.mock import patch
import fingerprint as f
import http.server,threading,time

class FingerprintTests(unittest.TestCase):
    def test_selection_rejects_empty_duplicate_oversize_and_sql(self):
        for raw in ['', 'a,a', ',a', "x');DROP TABLE assets;--", ','.join(str(i) for i in range(101))]:
            with self.assertRaises(ValueError):f.selection_ids(raw)
        self.assertEqual(f.selection_ids('asset-1,asset-2'),['asset-1','asset-2'])

    def test_selection_snapshot_scope_and_resume(self):
        with tempfile.TemporaryDirectory() as d, patch.object(f,'DATA',pathlib.Path(d)), patch.object(f,'db_sql',return_value=json.dumps({'id':'asset-1','host':'https://fixture.example'})) as sql, patch.object(f,'run_batch',return_value={'processed':1}) as run:
            f.run_selection('fp-fixture','asset-1')
            self.assertIn("WHERE id IN ('asset-1')",sql.call_args.args[0])
            f.run_selection('fp-fixture','asset-1')
            self.assertEqual(sql.call_count,1)
            self.assertEqual(run.call_count,2)
            with self.assertRaises(ValueError):f.run_selection('fp-fixture','asset-2')
            self.assertEqual(run.call_count,2)

    def test_missing_selection_does_not_scan_or_prepare(self):
        with tempfile.TemporaryDirectory() as d, patch.object(f,'DATA',pathlib.Path(d)), patch.object(f,'db_sql',return_value=''), patch.object(f,'run_batch') as run:
            with self.assertRaises(ValueError):f.run_selection('fp-missing','asset-1')
            run.assert_not_called()
            self.assertFalse((pathlib.Path(d)/'fp-missing').exists())

    def test_default_ports_are_same_origin(self):
        self.assertTrue(f.same_origin('https://fixture.example:443/','https://fixture.example/app.js'))
        self.assertFalse(f.same_origin('https://fixture.example:443/','https://fixture.example:8443/app.js'))

    def test_connection_close_response_body(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200);self.send_header('Connection','close');self.end_headers();self.wfile.write(b'<title>Casdoor</title>')
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.object(f,'public_addresses',return_value=['127.0.0.1']):
                status,headers,body=f.fetch('http://fixture.example:'+str(server.server_port)+'/',f.RateLimit(),time.monotonic()+5)
            self.assertEqual(status,200);self.assertIn('Casdoor',f.identify(body.decode()))
        finally:server.shutdown();server.server_close();thread.join()
    def test_targets(self):
        self.assertEqual(f.target({'host':'https://example.com/delete','protocol':'https','port':443}),'https://example.com:443/')
        self.assertIsNone(f.target({'host':'example.com','protocol':'ssh','port':22}))
        self.assertIsNone(f.target({'host':'https://user:secret@example.com'}))
        self.assertIsNone(f.target({'host':'example.com','port':12345}))
    def test_private_dns(self):
        for ip in ['127.0.0.1','10.1.1.1','169.254.169.254','::1']:
            with patch.object(f.socket,'getaddrinfo',return_value=[(0,0,0,'',(ip,443))]):
                with self.assertRaises(ValueError):f.public_addresses('example.com',443)
    def test_known_and_negative(self):
        self.assertIn('HZero',f.identify('window.hzero.config={}'))
        self.assertIn('Casdoor',f.identify('<title>Casdoor</title>'))
        self.assertNotIn('HZero',f.identify('SRM oauth/token Spring nginx'))
        self.assertNotIn('Casdoor',f.identify('url=https://casdoor.example.com'))
    def test_scope_and_evidence(self):
        responses=[(200,{'content-type':'text/html'},b'<script src="/app.js"></script><script src="https://outside.example/app.js"></script>'),(200,{},b'hzero-front-dev')]
        with patch.object(f,'fetch',side_effect=responses) as fetch:
            r=f.inspect({'host':'https://example.com','protocol':'https','port':443},None)
        self.assertEqual(fetch.call_count,2);self.assertEqual(r['state'],'identified')
        self.assertNotIn('hzero-front-dev',json.dumps(r));self.assertIn('HZero',r['technologies'])
    def test_outside_redirect(self):
        with patch.object(f,'fetch',return_value=(302,{'location':'https://outside.example/'},b'')) as fetch:
            r=f.inspect({'host':'https://example.com','protocol':'https'},None)
        self.assertEqual(fetch.call_count,1);self.assertTrue(r['redirect_out_of_scope'])
    def test_unreachable_not_no_match(self):
        with patch.object(f,'fetch',side_effect=TimeoutError):r=f.inspect({'host':'https://example.com','protocol':'https'},None)
        self.assertEqual(r['state'],'unreachable')
    def test_job_path_cannot_escape(self):
        for name in ['../config','..','X:/temp','job\\file']:
            with self.assertRaises(ValueError):f.job_path(name)

if __name__=='__main__':unittest.main()

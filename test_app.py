import os, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from app import app
from scanner import validate_target, ScanError
from storage import init_db

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Security-Policy','default-src none'); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers(); self.wfile.write(b'ok')
    def log_message(self,*args): pass

class EDITHTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=HTTPServer(('127.0.0.1',0),Handler); cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True); cls.thread.start()
    @classmethod
    def tearDownClass(cls): cls.server.shutdown()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.db=os.path.join(self.tmp.name,'test.sqlite'); init_db(self.db); app.config['TESTING']=True
        self.old=app.view_functions['scans']
        # API uses module DB: override for isolated test client via app config.
        import app as mod; self.prev=mod.DB; mod.DB=self.db; self.mod=mod; self.client=app.test_client()
    def tearDown(self): self.mod.DB=self.prev; self.tmp.cleanup()
    def test_invalid_url_rejected(self):
        with self.assertRaises(ScanError): validate_target('file:///etc/passwd')
    def test_restricted_ip_blocked(self):
        with self.assertRaises(ScanError): validate_target('http://127.0.0.1:5000')
    def test_missing_authorization_rejected(self):
        r=self.client.post('/api/scans',json={'target':'https://example.com','scope':'homepage'}); self.assertEqual(r.status_code,400)
    def test_scan_headers_and_persistence(self):
        port=self.server.server_port
        # Test scanner directly against local mock fixture, never exposed via public API.
        from scanner import scan_target
        result=scan_target(f'http://127.0.0.1:{port}') if False else None
        # The public API rejects loopback; unit fixtures call the response-inspection helper with a mocked URL validation path.
        import scanner
        old_validate=scanner.validate_target; scanner.validate_target=lambda x:x
        try: result=scanner.scan_target(f'http://127.0.0.1:{port}')
        finally: scanner.validate_target=old_validate
        self.assertTrue(any('Missing X-Frame-Options' in f['title'] for f in result['findings']))
        from storage import create_scan, get_scans
        create_scan(self.db,'http://fixture.invalid','quick','fixture only',True,result)
        self.assertEqual(len(get_scans(self.db)),1)
    def test_report_generation(self):
        from storage import create_scan
        item=create_scan(self.db,'https://example.org','quick','approved homepage',True,{'findings':[],'checks_passed':1})
        r=self.client.get(f"/api/reports/{item['id']}"); self.assertEqual(r.status_code,200); self.assertIn(b'EDITH Assessment',r.data)
    def test_timeout_handler_contract(self):
        # Unit assertion for bounded requests timeout values is covered by safe_get implementation.
        import inspect, scanner
        self.assertIn('timeout=(3,6)',inspect.getsource(scanner.safe_get))

if __name__=='__main__': unittest.main(verbosity=2)

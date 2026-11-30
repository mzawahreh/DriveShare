"""Run: python -m unittest discover -s tests -v"""
import os, sys, tempfile, unittest, subprocess, time, urllib.request, urllib.error, urllib.parse, http.cookiejar, socket, re, sqlite3
sys.path.insert(0,os.path.dirname(os.path.dirname(__file__)))
from db import hash_password,verify_password,hash_answer,verify_answer
from patterns import SessionManager,CarListingBuilder,recovery_chain,SecurePaymentProxy

class LogicTests(unittest.TestCase):
    def test_hashes(self):
        self.assertTrue(verify_password(hash_password('Password1'), 'Password1'))
        self.assertFalse(verify_password(hash_password('Password1'), 'wrong'))
        self.assertTrue(verify_answer(hash_answer('Blue'), 'blue'))
    def test_singleton(self):
        self.assertIs(SessionManager(),SessionManager())
        token=SessionManager().sign(1,'abcdef0123456789abcdef','secret')
        self.assertEqual(SessionManager().verify(token,'secret'),1)
        self.assertIsNone(SessionManager().verify(token+'z','secret'))
    def test_builder(self):
        car=CarListingBuilder('Test car',2024,100,'MI',5000).with_seats(4).build()
        self.assertEqual(car.seats,4)
        self.assertEqual(car.daily_price_cents,5000)

class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.db_path=os.path.join(cls.tmp.name,'test.sqlite3')
        s=socket.socket(); s.bind(('127.0.0.1',0)); cls.port=s.getsockname()[1]; s.close()
        env={**os.environ,'DRIVESHARE_DB':cls.db_path,'DRIVESHARE_PORT':str(cls.port),'DRIVESHARE_SECRET':'testing-only-secret'}
        cls.proc=subprocess.Popen([sys.executable,'server.py'],cwd=os.path.dirname(os.path.dirname(__file__)),env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(60):
            try:
                urllib.request.urlopen(f'http://127.0.0.1:{cls.port}/cars',timeout=1)
                break
            except Exception: time.sleep(.1)
        else: raise RuntimeError('Server could not start')
        cls.owner=cls.client();cls.renter=cls.client()
        cls.login(cls.owner,'owner@demo.test','Owner123!')
        cls.login(cls.renter,'renter@demo.test','Renter123!')
    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate();cls.proc.wait(timeout=5);cls.tmp.cleanup()
    @classmethod
    def client(cls):
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    @classmethod
    def get(cls,client,path):
        return client.open(f'http://127.0.0.1:{cls.port}{path}').read().decode()
    @classmethod
    def post(cls,client,path,data):
        page=cls.get(client,'/login')
        csrf=re.search(r'name="csrf" value="([a-f0-9]+)"',page).group(1)
        payload=urllib.parse.urlencode(dict(data,csrf=csrf)).encode()
        try:
            r=client.open(f'http://127.0.0.1:{cls.port}{path}',payload)
            return r.read().decode()
        except urllib.error.HTTPError as e:
            return e.read().decode()
    @classmethod
    def login(cls,client,email,pw):
        cls.post(client,'/login',dict(email=email,password=pw))
    def test_a_demo_accounts_and_listings(self):
        self.assertIn('Alex Owner',self.get(self.owner,'/dashboard'))
        self.assertIn('Tesla Model 3',self.get(self.renter,'/cars'))
    def test_b_booking_overlap_owner_approval_and_payment(self):
        from datetime import datetime,timedelta
        start=(datetime.now()+timedelta(days=20)).strftime('%Y-%m-%dT10:00')
        end=(datetime.now()+timedelta(days=22)).strftime('%Y-%m-%dT10:00')
        self.post(self.renter,'/book',dict(car_id=1,start=start,end=end))
        conn=sqlite3.connect(self.db_path)
        first=conn.execute('SELECT id FROM bookings ORDER BY id DESC LIMIT 1').fetchone()[0]
        self.assertIn('pending',self.get(self.renter,'/dashboard').lower())
        self.assertIn('already reserved',self.post(self.renter,'/book',dict(car_id=1,start=start,end=end)))
        self.post(self.owner,'/booking-action',dict(id=first,decision='approved'))
        self.assertIn('approved',self.get(self.renter,'/dashboard').lower())
        old=conn.execute('SELECT balance_cents FROM users WHERE id=2').fetchone()[0]
        self.post(self.renter,'/pay',dict(id=first))
        conn.close()
        conn=sqlite3.connect(self.db_path)
        new=conn.execute('SELECT balance_cents FROM users WHERE id=2').fetchone()[0]
        status=conn.execute('SELECT status FROM bookings WHERE id=?',(first,)).fetchone()[0]
        conn.close()
        self.assertLess(new,old);self.assertEqual(status,'paid')
        self.assertIn('Payment successful',self.get(self.renter,'/notifications'))
    def test_c_watch_price_trigger(self):
        from datetime import datetime,timedelta
        start=(datetime.now()+timedelta(days=35)).strftime('%Y-%m-%dT10:00')
        end=(datetime.now()+timedelta(days=36)).strftime('%Y-%m-%dT10:00')
        self.post(self.renter,'/watch',dict(car_id=2,start=start,end=end,max_price='40'))
        self.post(self.owner,'/update-car',dict(id=2,model='Toyota Camry',year=2022,mileage=25000,location='Detroit, MI',price=39,seats=5,transmission='Automatic',active='on'))
        self.assertIn('Watched car alert',self.get(self.renter,'/notifications'))
    def test_d_messages(self):
        self.post(self.renter,'/send-message',dict(recipient_id=1,body='Is the car clean?'))
        self.assertIn('Is the car clean?',self.get(self.owner,'/messages'))
    def test_e_recover_chain(self):
        guest=self.client()
        # Wrong response MUST fail without password change.
        self.assertIn('Security verification failed',self.post(guest,'/recover',dict(email='renter@demo.test',a1='blue',a2='wrong',a3='detroit',password='NewPass777')))
        self.post(guest,'/recover',dict(email='renter@demo.test',a1='blue',a2='milo',a3='detroit',password='NewPass777'))
        newclient=self.client()
        self.login(newclient,'renter@demo.test','NewPass777')
        self.assertIn('Jordan Renter',self.get(newclient,'/dashboard'))
    def test_f_csrf_and_unauthorized_payment(self):
        page=self.post(self.owner,'/pay',dict(id=1))
        self.assertIn('Only the booking renter',page)
        req=urllib.request.Request(f'http://127.0.0.1:{self.port}/logout',data=b'csrf=bad')
        try: self.owner.open(req)
        except urllib.error.HTTPError as ex:
            self.assertEqual(ex.code,400)
        else: self.fail('CSRF missing protection')

if __name__=='__main__':unittest.main()

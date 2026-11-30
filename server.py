"""DriveShare local web app. Standard library only: python server.py"""
import os, secrets, hmac, hashlib, html, re, sqlite3
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit, quote
from http.cookies import SimpleCookie
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from db import connect, init_db, seed_demo, hash_password, hash_answer, verify_password, period_free, notify
from patterns import (SessionManager, CarListingBuilder, CarWatchSubject,
                      UIMediator, SecurePaymentProxy, recovery_chain)

SECRET = os.environ.get('DRIVESHARE_SECRET', '')
if not SECRET:
    SECRET = secrets.token_hex(32)  # rotating at restart signs out current sessions
SESSIONS = SessionManager()
STATIC_PATH = os.path.join(os.path.dirname(__file__), 'static', 'style.css')


def esc(value):
    return html.escape(str(value if value is not None else ''), quote=True)

def money(cents):
    return f'${cents / 100:,.2f}'

def parse_money(value):
    try:
        number = Decimal(str(value))
        cents = int((number * 100).quantize(Decimal('1'), rounding=ROUND_HALF_UP))
        if not number.is_finite() or cents < 1 or cents > 10_000_000:
            raise ValueError
        return cents
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError('Enter a valid positive price.')

def dates(start, end):
    try:
        a = datetime.strptime(start, '%Y-%m-%dT%H:%M')
        b = datetime.strptime(end, '%Y-%m-%dT%H:%M')
        if a >= b or a < datetime.now().replace(second=0, microsecond=0):
            raise ValueError
        hours = (b-a).total_seconds()/3600
        if hours > 24 * 90:
            raise ValueError
        return a, b
    except (ValueError, TypeError):
        raise ValueError('Select future start/end times (max 90 days) with end after start.')

def shell(title, content, user=None, notice=None, csrf=''):
    nav = ('<a href="/cars">Explore cars</a>'
           + ('<a href="/dashboard">Dashboard</a><a href="/notifications">Notifications</a><a href="/messages">Messages</a>'
              '<form method="post" action="/logout" class="navform">'+csrf+'<button class="ghost">Log out</button></form>' if user else
              '<a href="/login">Log in</a><a class="nav-sign" href="/register">Sign up</a>'))
    alert = f'<div class="notice">{esc(notice)}</div>' if notice else ''
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)} | DriveShare</title><link rel="stylesheet" href="/static/style.css"></head><body><header class="topbar"><div class="container nav"><a class="logo" href="/cars"><span class="logo-icon">D</span> Drive<span>Share</span></a><nav>{nav}</nav></div></header><main class="container">{alert}{content}</main><footer class="footer">DriveShare • Educational demo • Simulated payments only</footer></body></html>'''

def field(label, name, typ='text', value='', extra=''):
    return f'<label>{esc(label)}<input name="{esc(name)}" type="{typ}" value="{esc(value)}" {extra} required></label>'

def hidden_csrf(token):
    return f'<input type="hidden" name="csrf" value="{esc(token)}">'

def car_card(car):
    return f'''<article class="car"><div class="car-art"><div class="car-emoji">🚘</div><span class="tag">{esc(car['transmission'])}</span></div><div class="car-body"><div class="car-title"><strong>{esc(car['year'])} {esc(car['model'])}</strong><span class="price">{money(car['daily_price_cents'])}<small>/day</small></span></div><p class="muted">📍 {esc(car['location'])} · {esc(car['seats'])} seats</p><a href="/car?id={car['id']}" class="btn small">View details</a></div></article>'''

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print('[DriveShare]', fmt % args)
    def parse_request_context(self):
        self.path_parts = urlsplit(self.path)
        self.route = self.path_parts.path
        self.params = {k:v[-1] for k,v in parse_qs(self.path_parts.query).items()}
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get('Cookie',''))
        except Exception:
            pass
        self.nonce = cookies['ds_nonce'].value if 'ds_nonce' in cookies else secrets.token_urlsafe(24)
        self.set_nonce = 'ds_nonce' not in cookies
        self.user = None
        if 'ds_session' in cookies:
            uid = SESSIONS.verify(cookies['ds_session'].value, SECRET)
            if uid is not None:
                with connect() as c:
                    self.user = c.execute('SELECT * FROM users WHERE id=?',(uid,)).fetchone()
        self.csrf = hmac.new(SECRET.encode(), self.nonce.encode(), hashlib.sha256).hexdigest()
        self.csrf_html = hidden_csrf(self.csrf)
    def send_page(self, title, content, status=200, notice=None, session_cookie=None, logout=False):
        body = shell(title, content, self.user, notice, self.csrf_html).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'")
        if self.set_nonce:
            self.send_header('Set-Cookie', f'ds_nonce={self.nonce}; HttpOnly; SameSite=Lax; Path=/')
        if session_cookie:
            self.send_header('Set-Cookie', f'ds_session={session_cookie}; HttpOnly; SameSite=Lax; Path=/')
        if logout:
            self.send_header('Set-Cookie', 'ds_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/')
        self.end_headers(); self.wfile.write(body)
    def go(self, location, session_cookie=None, logout=False):
        self.send_response(303)
        self.send_header('Location', location)
        if self.set_nonce:
            self.send_header('Set-Cookie', f'ds_nonce={self.nonce}; HttpOnly; SameSite=Lax; Path=/')
        if session_cookie:
            self.send_header('Set-Cookie', f'ds_session={session_cookie}; HttpOnly; SameSite=Lax; Path=/')
        if logout:
            self.send_header('Set-Cookie', 'ds_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/')
        self.end_headers()
    def require_user(self):
        if not self.user:
            self.go('/login'); return False
        return True
    def fail(self, message, status=400):
        self.send_page('Notice', f'<section class="panel narrow"><h1>Could not complete action</h1><p>{esc(message)}</p><a class="btn" href="/dashboard">Go to dashboard</a></section>',status)
    def do_GET(self):
        self.parse_request_context()
        if self.route == '/static/style.css':
            data=open(STATIC_PATH,'rb').read()
            self.send_response(200); self.send_header('Content-Type','text/css'); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data); return
        try:
            if self.route in ('/','/cars'): return self.list_cars()
            if self.route == '/car': return self.view_car()
            if self.route == '/login': return self.login_page()
            if self.route == '/register': return self.register_page()
            if self.route == '/recover': return self.recover_page()
            if self.route == '/dashboard': return self.dashboard()
            if self.route == '/new-car': return self.car_form()
            if self.route == '/edit-car': return self.car_form(edit=True)
            if self.route == '/notifications': return self.notifications()
            if self.route == '/messages': return self.messages()
            self.fail('Page not found.',404)
        except (ValueError,TypeError):
            self.fail('Invalid request.',400)
    def read_form(self):
        size = int(self.headers.get('Content-Length','0'))
        if size > 20000 or size < 0:
            raise ValueError('Form too large.')
        form = {k:v[-1] for k,v in parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True).items()}
        if not hmac.compare_digest(form.get('csrf',''), self.csrf):
            raise PermissionError('Invalid form security token. Reload the page and try again.')
        return form
    def do_POST(self):
        self.parse_request_context()
        try:
            f = self.read_form()
            if self.route == '/register': return self.register(f)
            if self.route == '/login': return self.login(f)
            if self.route == '/recover': return self.recover(f)
            if not self.require_user(): return
            actions = {'/logout':self.logout, '/create-car':self.create_car, '/update-car':self.update_car,
                       '/book':self.book, '/booking-action':self.booking_action, '/pay':self.pay,
                       '/watch':self.watch, '/unwatch':self.unwatch, '/send-message':self.send_message,
                       '/notifications-read':self.read_notifications}
            if self.route not in actions: return self.fail('Action not found.',404)
            return actions[self.route](f)
        except (ValueError,PermissionError,sqlite3.IntegrityError) as ex:
            return self.fail(str(ex),400)
    def list_cars(self):
        loc=self.params.get('location','').strip(); max_price=self.params.get('max_price','').strip()
        start=self.params.get('start',''); end=self.params.get('end','')
        sql='SELECT * FROM cars WHERE active=1'; args=[]
        if loc: sql+=' AND LOWER(location) LIKE ?'; args.append('%'+loc.lower()+'%')
        if max_price: sql+=' AND daily_price_cents<=?'; args.append(parse_money(max_price))
        if start and end:
            dates(start,end)
            sql+=' AND NOT EXISTS(SELECT 1 FROM bookings b WHERE b.car_id=cars.id AND b.status IN (\'pending\',\'approved\',\'paid\') AND b.start_at < ? AND b.end_at > ?)'
            args.extend([end,start])
        with connect() as c: cars=c.execute(sql+' ORDER BY id DESC',args).fetchall()
        filt = f'''<form class="filters" method="get" action="/cars">{field('Pickup location','location',value=loc,extra='placeholder="Detroit"').replace(' required','')}<label>Start<input type="datetime-local" name="start" value="{esc(start)}"></label><label>End<input type="datetime-local" name="end" value="{esc(end)}"></label><label>Max $/day<input type="number" min="1" step=".01" name="max_price" value="{esc(max_price)}"></label><button class="btn">Search cars</button></form>'''
        cards=''.join(car_card(c) for c in cars) or '<div class="empty">No matching cars. Try changing the filters.</div>'
        hero='<section class="hero"><div><span class="eyebrow">PEER-TO-PEER CAR SHARING</span><h1>Your next ride,<br><em>on your terms.</em></h1><p>Discover vehicles from local owners. Book in minutes, explore with confidence.</p><a class="btn light" href="#discover">Explore vehicles</a></div><div class="hero-mark">🚙</div></section>'
        self.send_page('Explore cars',hero+'<section id="discover"><div class="section-head"><h2>Find your perfect car</h2><span>Flexible rentals, local pickup</span></div>'+filt+f'<div class="cards">{cards}</div></section>')
    def view_car(self):
        cid=int(self.params.get('id','0'))
        with connect() as c: car=c.execute('SELECT cars.*, users.name AS owner_name FROM cars JOIN users ON users.id=cars.owner_id WHERE cars.id=?',(cid,)).fetchone()
        if not car: return self.fail('Car does not exist.',404)
        owner=self.user and self.user['id']==car['owner_id']
        content=f'''<div class="back"><a href="/cars">← All cars</a></div><div class="detail-head"><div><span class="eyebrow">LOCAL RENTAL</span><h1>{esc(car['year'])} {esc(car['model'])}</h1><p>📍 {esc(car['location'])} · Hosted by {esc(car['owner_name'])}</p></div><div class="price-big">{money(car['daily_price_cents'])}<small> / day</small></div></div><div class="detail-art">🚘</div><div class="detail-grid"><section class="panel"><h2>About this car</h2><p>{esc(car['description'] or 'A comfortable ride available to book.')}</p><div class="specs"><span>⚙️ {esc(car['transmission'])}</span><span>👥 {car['seats']} seats</span><span>🛣️ {car['mileage']:,} miles</span></div></section>'''
        if owner:
            content+=f'<aside class="panel"><h2>Your listing</h2><a class="btn" href="/edit-car?id={cid}">Edit listing</a></aside>'
        elif self.user:
            content+=f'''<aside class="panel"><h2>Reserve this car</h2><form method="post" action="/book">{self.csrf_html}<input type="hidden" name="car_id" value="{cid}">{field('Pickup time','start','datetime-local')}{field('Return time','end','datetime-local')}<button class="btn full">Request booking</button></form><hr><h3>Watch this car</h3><p class="muted">Get notified when your dates are free and your target price is met.</p><form method="post" action="/watch">{self.csrf_html}<input type="hidden" name="car_id" value="{cid}">{field('Watch start','start','datetime-local')}{field('Watch end','end','datetime-local')}{field('Max daily price ($)','max_price','number',extra='min="1" step=".01"')}<button class="btn secondary full">Watch car</button></form><hr><form action="/send-message" method="post">{self.csrf_html}<input name="recipient_id" type="hidden" value="{car['owner_id']}"><label>Message owner<textarea name="body" maxlength="1500" required placeholder="Ask a question about pickup or availability"></textarea></label><button class="btn secondary">Send message</button></form></aside>'''
        else:
            content+='<aside class="panel"><h2>Ready to drive?</h2><p>Log in to book, watch or message the owner.</p><a class="btn" href="/login">Log in to continue</a></aside>'
        self.send_page(car['model'],content+'</div>')
    def login_page(self):
        content=f'''<section class="panel auth"><span class="eyebrow">WELCOME BACK</span><h1>Log in</h1><form method="post" action="/login">{self.csrf_html}{field('Email','email','email')}{field('Password','password','password')}<button class="btn full">Log in</button></form><p><a href="/recover">Forgot password?</a></p><p>New to DriveShare? <a href="/register">Create account</a></p><div class="hint">Demo owner: owner@demo.test / Owner123!<br>Demo renter: renter@demo.test / Renter123!</div></section>'''
        self.send_page('Log in',content)
    def register_page(self):
        questions=['What is your favorite color?','What was your first pet?','What is your birth city?','What was the name of your elementary school?','What is your favorite book?']
        selects=''
        for n in range(1,4):
            opts=''.join(f'<option value="{esc(q)}">{esc(q)}</option>' for q in questions)
            selects+=f'<label>Security question {n}<select name="q{n}" required>{opts}</select></label>'+field('Answer '+str(n),f'a{n}')
        self.send_page('Register',f'<section class="panel auth"><span class="eyebrow">JOIN THE COMMUNITY</span><h1>Create an account</h1><form method="post" action="/register">{self.csrf_html}{field("Full name","name")}{field("Email","email","email")}{field("Password (8+ chars)","password","password",extra="minlength=8")}{selects}<button class="btn full">Create account</button></form><p>Already registered? <a href="/login">Log in</a></p></section>')
    def recover_page(self):
        email=self.params.get('email','')
        with connect() as c: user=c.execute('SELECT * FROM users WHERE email=?',(email.lower(),)).fetchone() if email else None
        if user:
            questions=''.join(f'<p class="question">{i}. {esc(user[f"question{i}"])}</p>'+field(f'Answer {i}',f'a{i}') for i in range(1,4))
            form=f'''<form method="post" action="/recover">{self.csrf_html}<input type="hidden" name="email" value="{esc(email)}">{questions}{field('New password (8+ chars)','password','password',extra='minlength="8"')}<button class="btn full">Verify all three and reset</button></form>'''
        else:
            form=f'<form action="/recover" method="get">{field("Account email","email","email",email)}<button class="btn full">Find security questions</button></form>'
        self.send_page('Reset password',f'<section class="panel auth"><h1>Password recovery</h1><p>All three security answers must be correct.</p>{form}</section>')
    def register(self,f):
        name=f.get('name','').strip(); email=f.get('email','').strip().lower(); password=f.get('password','')
        if not (2<=len(name)<=70 and re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email) and len(password)>=8): raise ValueError('Enter valid name, email, and a password of at least 8 characters.')
        qs=[f.get(f'q{i}','') for i in range(1,4)]; ans=[f.get(f'a{i}','') for i in range(1,4)]
        if len(set(qs))!=3 or not all(qs) or not all(a.strip() for a in ans): raise ValueError('Choose three different questions and provide answers.')
        with connect() as c:
            c.execute('''INSERT INTO users (name,email,password_hash,question1,answer1_hash,question2,answer2_hash,question3,answer3_hash)
              VALUES(?,?,?,?,?,?,?,?,?)''',(name,email,hash_password(password),qs[0],hash_answer(ans[0]),qs[1],hash_answer(ans[1]),qs[2],hash_answer(ans[2])))
        self.go('/login')
    def login(self,f):
        with connect() as c: user=c.execute('SELECT * FROM users WHERE email=?',(f.get('email','').strip().lower(),)).fetchone()
        if not user or not verify_password(user['password_hash'],f.get('password','')): raise ValueError('Incorrect email or password.')
        self.go('/dashboard',session_cookie=SESSIONS.sign(user['id'],secrets.token_hex(18),SECRET))
    def recover(self,f):
        with connect() as c:
            user=c.execute('SELECT * FROM users WHERE email=?',(f.get('email','').strip().lower(),)).fetchone()
            if not user or not recovery_chain().verify(user,[f.get('a1',''),f.get('a2',''),f.get('a3','')]):
                raise ValueError('Security verification failed.')
            if len(f.get('password',''))<8: raise ValueError('New password must be 8 characters or longer.')
            c.execute('UPDATE users SET password_hash=? WHERE id=?',(hash_password(f['password']),user['id']))
            notify(c,user['id'],'Your account password was reset using the three security questions.')
        self.go('/login')
    def logout(self,f): self.go('/cars',logout=True)
    def dashboard(self):
        if not self.require_user(): return
        uid=self.user['id']
        with connect() as c:
            cars=c.execute('SELECT * FROM cars WHERE owner_id=? ORDER BY id DESC',(uid,)).fetchall()
            bookings=c.execute('''SELECT b.*,cars.model FROM bookings b JOIN cars ON cars.id=b.car_id
                WHERE b.renter_id=? OR b.owner_id=? ORDER BY b.id DESC''',(uid,uid)).fetchall()
            watches=c.execute('''SELECT w.*,c.model FROM watches w JOIN cars c ON c.id=w.car_id WHERE w.user_id=?''',(uid,)).fetchall()
            unread=c.execute('SELECT COUNT(*) FROM notifications WHERE user_id=? AND is_read=0',(uid,)).fetchone()[0]
        items=''
        for b in bookings:
            role='Owner' if b['owner_id']==uid else 'Renter'
            acts=''
            if role=='Owner' and b['status']=='pending':
                for val in ('approved','declined'):
                    acts+=f'<form method="post" action="/booking-action" class="inline">{self.csrf_html}<input type="hidden" name="id" value="{b["id"]}"><input type="hidden" name="decision" value="{val}"><button class="btn small {"secondary" if val=="declined" else ""}">{val.title()}</button></form>'
            if role=='Renter' and b['status']=='approved':
                acts+=f'<form method="post" action="/pay" class="inline">{self.csrf_html}<input type="hidden" name="id" value="{b["id"]}"><button class="btn small">Pay {money(b["total_cents"])}</button></form>'
            if role=='Renter' and b['status'] in ('pending','approved'):
                acts+=f'<form method="post" action="/booking-action" class="inline">{self.csrf_html}<input type="hidden" name="id" value="{b["id"]}"><input type="hidden" name="decision" value="cancelled"><button class="btn small secondary">Cancel</button></form>'
            items+=f'<div class="line-item"><div><strong>#{b["id"]} · {esc(b["model"])}</strong><p class="muted">{esc(b["start_at"].replace("T"," "))} → {esc(b["end_at"].replace("T"," "))}<br>{role} · {money(b["total_cents"])} · <span class="status">{esc(b["status"].title())}</span></p></div><div class="actions">{acts}</div></div>'
        car_rows=''.join(f'<div class="line-item"><span><strong>{esc(c["model"])}</strong><br><small>{money(c["daily_price_cents"])} / day · {"Active" if c["active"] else "Hidden"}</small></span><a class="btn small secondary" href="/edit-car?id={c["id"]}">Manage</a></div>' for c in cars) or '<p class="muted">No listings yet.</p>'
        watch_rows=''.join(f'<div class="line-item"><span><strong>{esc(w["model"])}</strong><br><small>Target: {money(w["max_daily_price"])} / day · {esc(w["start_at"][:10])}</small></span><form method="post" action="/unwatch">{self.csrf_html}<input type="hidden" name="id" value="{w["id"]}"><button class="btn small secondary">Remove</button></form></div>' for w in watches) or '<p class="muted">No watched cars yet.</p>'
        body=f'''<div class="dash-header"><div><span class="eyebrow">YOUR ACCOUNT</span><h1>Hello, {esc(self.user['name'])} 👋</h1><p>Manage your rentals, listings, and notifications.</p></div><div class="balance"><small>DEMO WALLET</small><strong>{money(self.user['balance_cents'])}</strong></div></div><div class="stats"><a href="/new-car">＋ Create a listing</a><a href="/notifications">🔔 {unread} unread alerts</a><a href="/messages">✉ View messages</a></div><div class="dash-grid"><section class="panel"><div class="section-head"><h2>Bookings</h2><a href="/cars">Find cars</a></div>{items or '<p class="muted">No bookings yet.</p>'}</section><div><section class="panel"><div class="section-head"><h2>My cars</h2><a href="/new-car">+ Add</a></div>{car_rows}</section><section class="panel"><h2>Watchlist</h2>{watch_rows}</section></div></div>'''
        self.send_page('Dashboard',body)
    def car_form(self,edit=False):
        if not self.require_user(): return
        car=None
        if edit:
            with connect() as c: car=c.execute('SELECT * FROM cars WHERE id=? AND owner_id=?',(int(self.params.get('id','0')),self.user['id'])).fetchone()
            if not car: return self.fail('Listing not found or you are not its owner.',404)
        val=lambda key,default='':car[key] if car else default
        action='/update-car' if edit else '/create-car'
        price=f'{val("daily_price_cents",0)/100:.2f}' if edit else ''
        hidden=f'<input type="hidden" name="id" value="{car["id"]}">' if edit else ''
        content=f'''<section class="panel form-page"><span class="eyebrow">OWNER STUDIO</span><h1>{'Edit your listing' if edit else 'List your vehicle'}</h1><p>Share the details renters need to make a confident choice.</p><form method="post" action="{action}">{self.csrf_html}{hidden}{field('Car make and model','model',value=val('model'),extra='maxlength="90"')}{field('Year','year','number',val('year'),extra='min="1980" max="2035"')}{field('Mileage','mileage','number',val('mileage'),extra='min="0" max="2000000"')}{field('Pickup location','location',value=val('location'),extra='maxlength="120"')}{field('Daily rate ($)','price','number',price,extra='min="1" step=".01"')}{field('Number of seats','seats','number',val('seats',5),extra='min="1" max="12"')}<label>Transmission<select name="transmission"><option {'selected' if val('transmission','Automatic')=='Automatic' else ''}>Automatic</option><option {'selected' if val('transmission')=='Manual' else ''}>Manual</option></select></label><label>Description<textarea name="description" maxlength="1000">{esc(val('description'))}</textarea></label>{'<label class="checkrow"><input type="checkbox" name="active" '+('checked' if car['active'] else '')+'> Available for bookings</label>' if edit else ''}<button class="btn full">{'Save changes' if edit else 'Publish listing'}</button></form></section>'''
        self.send_page('Edit car' if edit else 'New listing',content)
    def car_from_form(self,f):
        try:
            year=int(f.get('year','0')); mileage=int(f.get('mileage','-1')); seats=int(f.get('seats','0'))
        except ValueError: raise ValueError('Year, mileage, and seats must be numbers.')
        model=f.get('model','').strip(); loc=f.get('location','').strip()
        if not (2<=len(model)<=90 and 2<=len(loc)<=120 and 1980<=year<=2035 and 0<=mileage<=2000000 and 1<=seats<=12):
            raise ValueError('Invalid car details.')
        transmission=f.get('transmission','Automatic')
        if transmission not in ('Automatic','Manual'): raise ValueError('Invalid transmission.')
        return (CarListingBuilder(model,year,mileage,loc,parse_money(f.get('price')))
                .with_description(f.get('description','')[:1000]).with_seats(seats).with_transmission(transmission).build())
    def create_car(self,f):
        car=self.car_from_form(f)
        with connect() as c:
            cur=c.execute('''INSERT INTO cars(owner_id,model,year,mileage,location,daily_price_cents,description,seats,transmission)
              VALUES(?,?,?,?,?,?,?,?,?)''',(self.user['id'],car.model,car.year,car.mileage,car.location,car.daily_price_cents,car.description,car.seats,car.transmission))
            UIMediator(c).car_changed(cur.lastrowid)
        self.go('/dashboard')
    def update_car(self,f):
        car=self.car_from_form(f); cid=int(f.get('id','0'))
        with connect() as c:
            row=c.execute('SELECT * FROM cars WHERE id=? AND owner_id=?',(cid,self.user['id'])).fetchone()
            if not row: raise PermissionError('You do not own this listing.')
            # Pending/approved/paid bookings remain honored even when listing becomes hidden.
            c.execute('''UPDATE cars SET model=?,year=?,mileage=?,location=?,daily_price_cents=?,description=?,seats=?,transmission=?,active=? WHERE id=?''',
                     (car.model,car.year,car.mileage,car.location,car.daily_price_cents,car.description,car.seats,car.transmission,int(f.get('active')=='on'),cid))
            UIMediator(c).car_changed(cid)
        self.go('/dashboard')
    def book(self,f):
        cid=int(f.get('car_id','0')); start=f.get('start',''); end=f.get('end',''); a,b=dates(start,end)
        with connect() as c:
            c.execute('BEGIN IMMEDIATE')  # serialize availability check and insertion
            car=c.execute('SELECT * FROM cars WHERE id=? AND active=1',(cid,)).fetchone()
            if not car: raise ValueError('Car is no longer available.')
            if car['owner_id']==self.user['id']: raise ValueError('You cannot book your own car.')
            if not period_free(c,cid,start,end): raise ValueError('Car is already reserved for overlapping dates/times.')
            # Charge whole rental days, rounding up partial days.
            hours=(b-a).total_seconds()/3600
            total=car['daily_price_cents'] * int((hours+23.999999)/24)
            bid=c.execute('''INSERT INTO bookings(car_id,renter_id,owner_id,start_at,end_at,total_cents)
                   VALUES(?,?,?,?,?,?)''',(cid,self.user['id'],car['owner_id'],start,end,total)).lastrowid
            notify(c,car['owner_id'],f'New booking request #{bid} for {car["model"]}.')
            notify(c,self.user['id'],f'Booking request #{bid} sent. Awaiting owner approval.')
            UIMediator(c).booking_changed(cid)
        self.go('/dashboard')
    def booking_action(self,f):
        bid=int(f.get('id','0')); decision=f.get('decision','')
        with connect() as c:
            c.execute('BEGIN IMMEDIATE')
            b=c.execute('SELECT * FROM bookings WHERE id=?',(bid,)).fetchone()
            if not b: raise ValueError('Booking not found.')
            if decision in ('approved','declined') and self.user['id']==b['owner_id'] and b['status']=='pending':
                pass
            elif decision=='cancelled' and self.user['id']==b['renter_id'] and b['status'] in ('pending','approved'):
                pass
            else: raise PermissionError('This booking action is not permitted.')
            c.execute('UPDATE bookings SET status=? WHERE id=?',(decision,bid))
            receiver=b['renter_id'] if decision!='cancelled' else b['owner_id']
            notify(c,receiver,f'Booking #{bid} is now {decision}.')
            UIMediator(c).booking_changed(b['car_id'])
        self.go('/dashboard')
    def pay(self,f):
        bid=int(f.get('id','0'))
        with connect() as c:
            c.execute('BEGIN IMMEDIATE')
            b=c.execute('SELECT * FROM bookings WHERE id=?',(bid,)).fetchone()
            if not b: raise ValueError('Booking not found.')
            amount=SecurePaymentProxy().pay(c,b,self.user['id'])
            UIMediator(c).payment_completed(b,amount)
        self.go('/dashboard')
    def watch(self,f):
        cid=int(f.get('car_id','0')); start=f.get('start',''); end=f.get('end',''); dates(start,end)
        max_price=parse_money(f.get('max_price'))
        with connect() as c:
            car=c.execute('SELECT * FROM cars WHERE id=?',(cid,)).fetchone()
            if not car or car['owner_id']==self.user['id']: raise ValueError('Cannot watch this car.')
            c.execute('''INSERT OR IGNORE INTO watches(car_id,user_id,start_at,end_at,max_daily_price)
               VALUES(?,?,?,?,?)''',(cid,self.user['id'],start,end,max_price))
            c.execute('UPDATE watches SET max_daily_price=? WHERE car_id=? AND user_id=? AND start_at=? AND end_at=?',
                      (max_price,cid,self.user['id'],start,end))
            UIMediator(c).car_changed(cid)
        self.go('/dashboard')
    def unwatch(self,f):
        with connect() as c: c.execute('DELETE FROM watches WHERE id=? AND user_id=?',(int(f.get('id','0')),self.user['id']))
        self.go('/dashboard')
    def notifications(self):
        if not self.require_user(): return
        with connect() as c: notes=c.execute('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC',(self.user['id'],)).fetchall()
        rows=''.join(f'<div class="line-item"><div><strong>{"● " if not n["is_read"] else ""}{esc(n["body"])}</strong><p class="muted">{esc(n["created_at"])}</p></div></div>' for n in notes) or '<p>No notifications yet.</p>'
        self.send_page('Notifications',f'<section class="panel"><div class="section-head"><h1>Notifications</h1><form action="/notifications-read" method="post">{self.csrf_html}<button class="btn secondary">Mark all read</button></form></div>{rows}</section>')
    def read_notifications(self,f):
        with connect() as c:c.execute('UPDATE notifications SET is_read=1 WHERE user_id=?',(self.user['id'],))
        self.go('/notifications')
    def messages(self):
        if not self.require_user(): return
        uid=self.user['id']
        with connect() as c:
            messages=c.execute('''SELECT m.*,a.name AS sender_name,b.name AS recipient_name FROM messages m
                  JOIN users a ON a.id=m.sender_id JOIN users b ON b.id=m.recipient_id
                  WHERE m.sender_id=? OR m.recipient_id=? ORDER BY m.id DESC''',(uid,uid)).fetchall()
            users=c.execute('SELECT id,name,email FROM users WHERE id != ? ORDER BY name',(uid,)).fetchall()
        opts=''.join(f'<option value="{u["id"]}">{esc(u["name"])} ({esc(u["email"])})</option>' for u in users)
        msg=''.join(f'<div class="line-item"><div><strong>{esc(m["sender_name"])} → {esc(m["recipient_name"])}</strong><p>{esc(m["body"])}</p><small class="muted">{esc(m["created_at"])}</small></div></div>' for m in messages) or '<p>No messages yet.</p>'
        self.send_page('Messages',f'<div class="dash-grid"><section class="panel"><h1>Messages</h1>{msg}</section><aside class="panel"><h2>New message</h2><form action="/send-message" method="post">{self.csrf_html}<label>Recipient<select name="recipient_id">{opts}</select></label><label>Your message<textarea name="body" maxlength="1500" required></textarea></label><button class="btn">Send message</button></form></aside></div>')
    def send_message(self,f):
        recipient=int(f.get('recipient_id','0')); body=f.get('body','').strip()
        if not (1<=len(body)<=1500): raise ValueError('Message must be 1–1500 characters.')
        with connect() as c:
            other=c.execute('SELECT id FROM users WHERE id=?',(recipient,)).fetchone()
            if not other or recipient==self.user['id']: raise ValueError('Invalid recipient.')
            c.execute('INSERT INTO messages(sender_id,recipient_id,body) VALUES(?,?,?)',(self.user['id'],recipient,body))
            notify(c,recipient,f'New message from {self.user["name"]}.')
        self.go('/messages')

def main():
    init_db(); seed_demo()
    host=os.environ.get('DRIVESHARE_HOST','127.0.0.1')
    port=int(os.environ.get('DRIVESHARE_PORT','8000'))
    print(f'DriveShare running at http://{host}:{port}')
    print('Press Ctrl+C to stop')
    ThreadingHTTPServer((host,port), Handler).serve_forever()

if __name__=='__main__': main()

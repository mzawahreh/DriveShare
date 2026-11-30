"""SQLite persistence: parameterized SQL, password hashing, atomic reservations."""
import os, sqlite3, hashlib, secrets, hmac
from datetime import datetime
DB_PATH = os.environ.get('DRIVESHARE_DB', os.path.join(os.path.dirname(__file__), 'driveshare.sqlite3'))

def connect():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    conn.execute('PRAGMA busy_timeout=15000')
    return conn

def hash_answer(text):
    """Salt and PBKDF2-hash passwords and normalized recovery answers."""
    salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac('sha256', text.strip().casefold().encode(), salt, 180000)
    return salt.hex() + '$' + key.hex()

def verify_answer(stored, text):
    try:
        salt, expected = stored.split('$', 1)
        check = hashlib.pbkdf2_hmac('sha256', text.strip().casefold().encode(), bytes.fromhex(salt), 180000)
        return hmac.compare_digest(check, bytes.fromhex(expected))
    except (ValueError, AttributeError):
        return False

def hash_password(text):
    salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac('sha256', text.encode(), salt, 180000)
    return salt.hex() + '$' + key.hex()

def verify_password(stored, text):
    try:
        salt, expected = stored.split('$', 1)
        key = hashlib.pbkdf2_hmac('sha256', text.encode(), bytes.fromhex(salt), 180000)
        return hmac.compare_digest(key, bytes.fromhex(expected))
    except (ValueError, AttributeError):
        return False

def notify(conn, user_id, text):
    conn.execute('INSERT INTO notifications(user_id,body) VALUES (?,?)', (user_id,text))

def period_free(conn, car_id, start, end, exclude_id=None):
    """Half-open time intervals [start,end); adjoining bookings are allowed."""
    row = conn.execute('''SELECT COUNT(*) AS n FROM bookings
        WHERE car_id=? AND status IN ('pending','approved','paid')
        AND start_at < ? AND end_at > ? AND (? IS NULL OR id != ?)''',
        (car_id,end,start,exclude_id,exclude_id)).fetchone()
    return row['n'] == 0

def init_db():
    with connect() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL, question1 TEXT NOT NULL, answer1_hash TEXT NOT NULL,
          question2 TEXT NOT NULL, answer2_hash TEXT NOT NULL,
          question3 TEXT NOT NULL, answer3_hash TEXT NOT NULL,
          balance_cents INTEGER NOT NULL DEFAULT 100000);
        CREATE TABLE IF NOT EXISTS cars (
          id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
          model TEXT NOT NULL, year INTEGER NOT NULL, mileage INTEGER NOT NULL,
          location TEXT NOT NULL, daily_price_cents INTEGER NOT NULL,
          description TEXT DEFAULT '', seats INTEGER DEFAULT 5,
          transmission TEXT DEFAULT 'Automatic', active INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS bookings (
          id INTEGER PRIMARY KEY, car_id INTEGER NOT NULL REFERENCES cars(id),
          renter_id INTEGER NOT NULL REFERENCES users(id), owner_id INTEGER NOT NULL REFERENCES users(id),
          start_at TEXT NOT NULL, end_at TEXT NOT NULL, total_cents INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          CHECK(start_at < end_at));
        CREATE TABLE IF NOT EXISTS watches (
          id INTEGER PRIMARY KEY, car_id INTEGER NOT NULL REFERENCES cars(id),
          user_id INTEGER NOT NULL REFERENCES users(id), start_at TEXT NOT NULL,
          end_at TEXT NOT NULL, max_daily_price INTEGER,
          last_match INTEGER NOT NULL DEFAULT 0,
          UNIQUE(car_id,user_id,start_at,end_at));
        CREATE TABLE IF NOT EXISTS notifications (
          id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
          body TEXT NOT NULL, is_read INTEGER NOT NULL DEFAULT 0,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS messages (
          id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL REFERENCES users(id),
          recipient_id INTEGER NOT NULL REFERENCES users(id),
          body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX IF NOT EXISTS booking_overlap ON bookings(car_id,start_at,end_at,status);
        CREATE INDEX IF NOT EXISTS watches_car ON watches(car_id);
        ''')

def seed_demo():
    """Demo accounts; never use these credentials for a production deployment."""
    with connect() as c:
        if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]:
            return
        people = [('Alex Owner','owner@demo.test','Owner123!'), ('Jordan Renter','renter@demo.test','Renter123!')]
        qs = ('What is your favorite color?','What was your first pet?','What is your birth city?')
        for name,email,password in people:
            c.execute('''INSERT INTO users(name,email,password_hash,question1,answer1_hash,question2,answer2_hash,question3,answer3_hash)
                        VALUES(?,?,?,?,?,?,?,?,?)''', (name,email,hash_password(password),qs[0],hash_answer('blue'),qs[1],hash_answer('milo'),qs[2],hash_answer('detroit')))
        car_data = [('Tesla Model 3',2023,18000,'Dearborn, MI',8900,'Electric, easy pickup.',5,'Automatic'),
                    ('Toyota Camry',2022,25000,'Detroit, MI',5900,'Comfortable and fuel-efficient.',5,'Automatic'),
                    ('Jeep Wrangler',2021,33000,'Ann Arbor, MI',10500,'Ready for the weekend.',5,'Automatic')]
        for x in car_data:
            c.execute('''INSERT INTO cars(owner_id,model,year,mileage,location,daily_price_cents,description,seats,transmission)
                         VALUES(1,?,?,?,?,?,?,?,?)''', x)

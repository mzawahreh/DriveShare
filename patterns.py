"""The six required GoF patterns, with explicit classes used by server.py."""
from dataclasses import dataclass
from decimal import Decimal
import hmac

class SessionManager:
    """Singleton: central policy for signing/verifying browser sessions.

    Authentication identity is stored in a SIGNED CLIENT COOKIE per user, never
    in a global current_user variable (which would leak across visitors).
    """
    _instance = None
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    def sign(self, user_id, nonce, secret):
        import hashlib
        msg = f'{user_id}:{nonce}'
        sig = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
        return f'{msg}:{sig}'
    def verify(self, value, secret):
        import hashlib
        try:
            uid, nonce, signature = value.split(':')
            if not uid.isdigit() or len(nonce) < 16:
                return None
            candidate = self.sign(uid, nonce, secret).rsplit(':', 1)[-1]
            return int(uid) if hmac.compare_digest(candidate, signature) else None
        except (ValueError, AttributeError):
            return None

class WatchObserver:
    """Observer interface for subscribed renter notifications."""
    def update(self, conn, watch, car, event):
        raise NotImplementedError

class RenterNotifier(WatchObserver):
    def update(self, conn, watch, car, event):
        from db import notify
        notify(conn, watch['user_id'], f"Watched car alert: {car['year']} {car['model']} now matches your price/availability settings ({event}).")

class CarWatchSubject:
    """Subject: checks each registered watch on relevant car changes."""
    def __init__(self, observer=None):
        self.observer = observer or RenterNotifier()
    def publish(self, conn, car_id, event):
        car = conn.execute('SELECT * FROM cars WHERE id=?', (car_id,)).fetchone()
        if not car:
            return
        watches = conn.execute('SELECT * FROM watches WHERE car_id=?', (car_id,)).fetchall()
        from db import period_free
        for watch in watches:
            price_ok = watch['max_daily_price'] is None or car['daily_price_cents'] <= watch['max_daily_price']
            availability_ok = period_free(conn, car_id, watch['start_at'], watch['end_at'])
            # Avoid repeated alerts while the condition remains true.
            match = int(price_ok and availability_ok and car['active'])
            if match and not watch['last_match']:
                self.observer.update(conn, watch, car, event)
            conn.execute('UPDATE watches SET last_match=? WHERE id=?', (match, watch['id']))

class UIMediator:
    """Mediator: route UI actions to cooperating modules without UI cross-calls."""
    def __init__(self, connection, watch_subject=None):
        self.conn = connection
        self.subject = watch_subject or CarWatchSubject()
    def car_changed(self, car_id):
        self.subject.publish(self.conn, car_id, 'listing updated')
    def booking_changed(self, car_id):
        self.subject.publish(self.conn, car_id, 'booking availability changed')
    def payment_completed(self, booking, amount_cents):
        from db import notify
        notify(self.conn, booking['renter_id'], f"Payment successful: ${amount_cents / 100:.2f} for booking #{booking['id']}.")
        notify(self.conn, booking['owner_id'], f"Payment received: ${amount_cents / 100:.2f} for booking #{booking['id']}.")

@dataclass
class CarListing:
    model: str
    year: int
    mileage: int
    location: str
    daily_price_cents: int
    description: str = ''
    seats: int = 5
    transmission: str = 'Automatic'

class CarListingBuilder:
    """Builder: required constructor fields + fluent optional options."""
    def __init__(self, model, year, mileage, location, daily_price_cents):
        self.values = dict(model=model, year=year, mileage=mileage, location=location,
                           daily_price_cents=daily_price_cents)
    def with_description(self, text):
        self.values['description'] = text
        return self
    def with_seats(self, seats):
        self.values['seats'] = seats
        return self
    def with_transmission(self, transmission):
        self.values['transmission'] = transmission
        return self
    def build(self):
        return CarListing(**self.values)

class PaymentGateway:
    def pay(self, conn, booking, payer_id):
        raise NotImplementedError

class DemoPaymentGateway(PaymentGateway):
    """Real payment processor is intentionally NOT connected."""
    def pay(self, conn, booking, payer_id):
        amount = booking['total_cents']
        row = conn.execute('SELECT balance_cents FROM users WHERE id=?', (payer_id,)).fetchone()
        if not row or row['balance_cents'] < amount:
            raise ValueError('Not enough demo balance.')
        conn.execute('UPDATE users SET balance_cents=balance_cents-? WHERE id=?', (amount, payer_id))
        conn.execute('UPDATE users SET balance_cents=balance_cents+? WHERE id=?', (amount, booking['owner_id']))
        conn.execute("UPDATE bookings SET status='paid' WHERE id=?", (booking['id'],))
        return amount

class SecurePaymentProxy(PaymentGateway):
    """Proxy checks authorization and state before delegating to gateway."""
    def __init__(self, gateway=None):
        self.gateway = gateway or DemoPaymentGateway()
    def pay(self, conn, booking, payer_id):
        if booking['renter_id'] != payer_id:
            raise PermissionError('Only the booking renter can pay.')
        if booking['status'] != 'approved':
            raise ValueError('Payment requires an approved, unpaid booking.')
        return self.gateway.pay(conn, booking, payer_id)

class SecurityQuestionHandler:
    """Chain of Responsibility: every handler must verify one answer."""
    def __init__(self, question_number, next_handler=None):
        self.number = question_number
        self.next_handler = next_handler
    def verify(self, user, answers):
        from db import verify_answer
        if not verify_answer(user[f'answer{self.number}_hash'], answers[self.number-1]):
            return False
        return self.next_handler.verify(user, answers) if self.next_handler else True

def recovery_chain():
    return SecurityQuestionHandler(1, SecurityQuestionHandler(2, SecurityQuestionHandler(3)))

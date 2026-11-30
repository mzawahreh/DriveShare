# DriveShare: UML Class Diagrams and Pattern Descriptions

These class diagrams describe real code in `patterns.py`, `db.py`, and `server.py`. Render Mermaid diagrams in GitHub Markdown (native Mermaid support) or <https://mermaid.live/>.

## 1. All design patterns, in one overview

```mermaid
classDiagram
  class SessionManager {
    -_instance
    +sign(user_id, nonce, secret)
    +verify(value, secret)
  }
  class Handler {
    +do_GET()
    +do_POST()
    +book(form)
    +pay(form)
  }
  class CarListing {
    +model: str
    +year: int
    +daily_price_cents: int
    +description: str
    +seats: int
  }
  class CarListingBuilder {
    +with_description(text)
    +with_seats(seats)
    +with_transmission(value)
    +build() CarListing
  }
  class WatchObserver {
    <<interface>>
    +update(conn, watch, car, event)
  }
  class RenterNotifier {
    +update(conn, watch, car, event)
  }
  class CarWatchSubject {
    -observer: WatchObserver
    +publish(conn, car_id, event)
  }
  class UIMediator {
    -conn
    -subject: CarWatchSubject
    +car_changed(car_id)
    +booking_changed(car_id)
    +payment_completed(booking, amount)
  }
  class PaymentGateway {
    <<interface>>
    +pay(conn, booking, payer_id)
  }
  class DemoPaymentGateway {
    +pay(conn, booking, payer_id)
  }
  class SecurePaymentProxy {
    -gateway: PaymentGateway
    +pay(conn, booking, payer_id)
  }
  class SecurityQuestionHandler {
    -number: int
    -next_handler: SecurityQuestionHandler
    +verify(user, answers)
  }
  Handler --> SessionManager: authenticates with
  Handler --> CarListingBuilder: builds listing
  CarListingBuilder --> CarListing: constructs
  Handler --> UIMediator: forwards events
  UIMediator --> CarWatchSubject: publishes
  CarWatchSubject --> WatchObserver: notifies
  RenterNotifier --|> WatchObserver
  Handler --> SecurePaymentProxy: requests payment
  SecurePaymentProxy --|> PaymentGateway
  DemoPaymentGateway --|> PaymentGateway
  SecurePaymentProxy --> DemoPaymentGateway: delegates
  Handler --> SecurityQuestionHandler: recovery chain
  SecurityQuestionHandler --> SecurityQuestionHandler: next
```

## 2. Session singleton

`SessionManager.__new__()` returns the same object each time. **Important security detail:** it centralizes signing and verification but does not store one globally shared `current_user`; that would conflate distinct user sessions. `Handler` reads a distinct signed cookie for each request and checks the users table.

## 3. Observer workflow

`watches` rows represent subscription state. When the owner changes a price or availability changes, `UIMediator` calls `CarWatchSubject.publish()`. The subject fetches all watches for the affected car, checks both the target max daily rate and whether all requested dates are free, and invokes `RenterNotifier.update()` only on transition to matching (`last_match=0` to `1`). A notification is added for the specific user.

## 4. Mediator workflow

The `Handler` HTTP controller never directly constructs the watch notification. It calls `UIMediator.car_changed`, `booking_changed` or `payment_completed`. The mediator coordinates observers and both payment notifications; this prevents separate UI workflows from directly managing one another.

## 5. Builder workflow

Required listing fields (make/model, year, mileage, pickup location, price) are provided at construction; optional attributes (description, seats, transmission) use fluent builder methods. `build()` returns a `CarListing` dataclass persisted by the server.

## 6. Payment proxy workflow

`SecurePaymentProxy.pay()` checks that the actor is the renter and booking status is `approved` before delegating to `DemoPaymentGateway.pay()`. The gateway checks wallet funds, debits the renter, credits the owner, marks the booking `paid`, and runs within the server's atomic database transaction. `UIMediator` notifies both accounts afterward. No real money is exchanged.

## 7. Recovery chain workflow

```mermaid
flowchart LR
  A[Forgot password request] --> Q1{Question 1 correct?}
  Q1 -->|No| X[Reject reset]
  Q1 -->|Yes| Q2{Question 2 correct?}
  Q2 -->|No| X
  Q2 -->|Yes| Q3{Question 3 correct?}
  Q3 -->|No| X
  Q3 -->|Yes| B[Write new password hash]
```

`recovery_chain()` constructs `SecurityQuestionHandler(1, SecurityQuestionHandler(2, SecurityQuestionHandler(3)))`. Each handler uses salted hashed-answer comparison and calls the next only if its own answer matches.

## 8. Car booking sequence

```mermaid
sequenceDiagram
  participant R as Renter UI
  participant H as Handler
  participant DB as SQLite
  participant M as UIMediator
  participant O as Owner UI
  R->>H: Request booking dates
  H->>DB: BEGIN IMMEDIATE
  H->>DB: Check for overlapping active bookings
  alt Overlap exists
    H-->>R: Booking denied
  else Available
    H->>DB: Insert pending booking
    H->>DB: Notify owner and renter
    H->>M: booking_changed(car_id)
    M->>DB: Evaluate watches
    H-->>R: Pending booking
    O->>H: Approve booking
    H->>DB: Set approved
    R->>H: Click Pay
    H->>DB: Debit renter and credit owner
    H->>M: payment_completed()
    H-->>R: Paid confirmation
  end
```

## 9. Relationship to schema

Classes represent the behavioral design; the relational model provides durable persistence. `User`, `Car`, `Booking`, `Watch`, `Notification`, and `Message` are stored as database rows rather than separately defined domain model classes. This is intentional and matches `db.py`/`server.py`.

# DriveShare database schema and descriptions

SQLite database created on first run by `db.init_db()`.

```mermaid
erDiagram
    USERS ||--o{ CARS : owns
    USERS ||--o{ BOOKINGS : rents
    USERS ||--o{ BOOKINGS : receives
    CARS ||--o{ BOOKINGS : reserved_for
    USERS ||--o{ WATCHES : subscribes
    CARS ||--o{ WATCHES : monitored_by
    USERS ||--o{ NOTIFICATIONS : receives
    USERS ||--o{ MESSAGES : sends
    USERS ||--o{ MESSAGES : receives
    USERS {
      int id PK
      text name
      text email UK
      text password_hash
      text question1
      text answer1_hash
      text question2
      text answer2_hash
      text question3
      text answer3_hash
      int balance_cents
    }
    CARS {
      int id PK
      int owner_id FK
      text model
      int year
      int mileage
      text location
      int daily_price_cents
      text description
      int seats
      text transmission
      int active
    }
    BOOKINGS {
      int id PK
      int car_id FK
      int renter_id FK
      int owner_id FK
      text start_at
      text end_at
      int total_cents
      text status
      text created_at
    }
    WATCHES {
      int id PK
      int car_id FK
      int user_id FK
      text start_at
      text end_at
      int max_daily_price
      int last_match
    }
    NOTIFICATIONS {
      int id PK
      int user_id FK
      text body
      int is_read
      text created_at
    }
    MESSAGES {
      int id PK
      int sender_id FK
      int recipient_id FK
      text body
      text created_at
    }
```

| Table | Purpose and key fields |
|---|---|
| `users` | Unique email, salted password and security-answer hashes, profile name, demo wallet cents. |
| `cars` | Owned listings with pricing, optional attributes, location and whole-listing `active` flag. |
| `bookings` | Booking ranges, role user IDs, quoted total, status (`pending`, `approved`, `paid`, `declined`, `cancelled`). |
| `watches` | Renter subscriptions with desired timestamps and maximum daily price, plus match-state flag to suppress duplicate alerts. |
| `notifications` | Per-user in-app event messages; `is_read` tracks viewing status. |
| `messages` | Timestamped direct messages and sender/recipient IDs. |

### Key integrity rules

- All monetary values are **integer cents** to avoid floating-point transaction errors.
- Bookings use ISO-like local timestamp strings (`YYYY-MM-DDTHH:MM`). Since fixed-width strings sort lexicographically, the SQL interval predicate is correct for timestamps in the same local time convention.
- Booking exclusivity checks rows in status `pending`, `approved`, or `paid`: `(stored.start_at < requested.end_at) AND (stored.end_at > requested.start_at)`. Checks and inserts run in a `BEGIN IMMEDIATE` transaction to prevent a concurrent double reservation.
- `watches` enforces uniqueness across `(car_id, user_id, start_at, end_at)`.
- Relationships use SQLite foreign keys enabled per connection.
- Secrets are not stored in plaintext. The three question prompts are stored as text so the user can answer them at recovery.

# DriveShare — Individual Term Project

**A fully runnable peer-to-peer car rental web application with six design patterns.**

## Start the application (Windows / macOS / Linux)

1. Install **Python 3.10 or newer** from <https://python.org>. During Windows installation, check **Add Python to PATH**.
2. Open a terminal in this extracted `DriveShare_Project` folder.
3. Run `python server.py` (Windows also supports `py server.py`).
4. Open **http://127.0.0.1:8000** in your browser.
5. Press `Ctrl+C` to stop the server.

**No pip install, external services, API keys, or MySQL required.** Python includes HTTP handling and SQLite. At first launch, the SQLite file `driveshare.sqlite3` is created and demonstration data is added automatically.

### Demo logins

| Role | Email | Password |
|---|---|---|
| Owner | `owner@demo.test` | `Owner123!` |
| Renter | `renter@demo.test` | `Renter123!` |

Demo security answers **in order**: `blue`, `milo`, `detroit` for both accounts. Both accounts start with **$1,000.00 in fake wallet credit**. Demo accounts are meant for local classroom demonstration only.

## Demo walkthrough

1. Visit the Explore page to search by location, price, and pickup/return times.
2. Log in as **owner**. Add a car through **Dashboard → Create a listing**, or edit a car's daily price and listing availability.
3. Log out, log in as **renter**, view a car, choose **future** pickup and return timestamps, and request a booking.
4. Attempt to book the *same car and time again*: the application rejects overlapping rentals.
5. Log back in as **owner**, open Dashboard, and **Approve** the pending booking.
6. Log in as **renter**, click **Pay $...**. This transfers simulated funds from renter wallet to owner wallet and sends notifications to both.
7. From the renter car page, set Watch start/end and a target daily price. From the owner account, lower the listed price to meet the threshold. Log back in as renter and inspect **Notifications**.
8. Send a message from renter to owner and review it in the owner inbox.
9. Log out and visit **Forgot password**. Enter renter's email, the three security answers and a new password. The chain only succeeds if *all three* answers match.
10. Explain the implementation of the **Observer** and **Proxy** patterns with `patterns.py` and the corresponding use sites in `server.py`.

**Note:** Use pickup/return times in the future; use watch dates outside existing bookings. To reset the sample project, stop the app, delete `driveshare.sqlite3`, and restart (this removes all demo changes).

## Design patterns (all required)

| Pattern | Code | Implementation |
|---|---|---|
| Singleton | `patterns.SessionManager` | Exactly one session signer/verifier object; a unique signed browser cookie identifies each user independently. |
| Observer | `CarWatchSubject`, `WatchObserver`, `RenterNotifier` | Watch records act as subscriptions. Changes to listings and bookings publish events to renter notification observers when criteria become true. |
| Mediator | `UIMediator` | Coordinates listing, booking, notification, and payment events; centralizes cross-component UI workflow communication. |
| Builder | `CarListingBuilder` | Construct car listings using required fields and fluent optional attributes. |
| Proxy | `SecurePaymentProxy` | Checks booking status and payer permissions before delegating a simulated wallet payment to `DemoPaymentGateway`. |
| Chain of Responsibility | `SecurityQuestionHandler` | Q1 → Q2 → Q3 handlers sequentially verify salted answer hashes. All three must pass before password reset. |

## Architecture

- `server.py`: HTTP routes, form handling, input validation, HTML views, workflow orchestration.
- `patterns.py`: explicit implementations of all six patterns.
- `db.py`: SQLite schema, hashed credentials, concurrency checks, sample data.
- `static/style.css`: responsive visual styling.
- `tests/test_app.py`: executable integration and unit tests.
- `docs/`: UML diagrams, database design, detailed report, source screenshots, video script.
- `presentation/`: slide deck.

All user-provided HTML output is escaped. Database statements use parameters. Passwords and recovery answers use PBKDF2-HMAC-SHA256 with random salts. Requests modifying state use CSRF tokens. Auth cookies use a rotating HMAC signing key. Bookings use `BEGIN IMMEDIATE` to serialize availability checking and insertion. Date intervals use `[start,end)` so adjoining rentals are allowed. Cancellation/declining a booking releases its dates. Payment has no external transactions.

### Limitations of this educational prototype

- Built to run **locally**, not exposed to the public internet; no TLS, production authentication rate limiting, persistent secret key configuration, professional email delivery, or third-party real payment gateway.
- Notifications are **in-app**, not email.
- Owner-managed `active` status represents whole-listing availability; fine-grained availability is derived from accepted or pending booking intervals (no separate block-off calendar UI).
- Messaging allows authenticated users to contact another registered user; in a production app contact permissions would be stricter.
- The watched-car alert triggers when price and requested dates first meet criteria; alerts do not repeat until conditions become false and later true again.
- Optional rental history and reviews are not implemented. **Existing booking records do remain on the Dashboard** as practical booking history.
- One wallet credit per account is fake demonstration funds, not a linked financial account. No real payment is processed.

## Tests

From the project folder:

```sh
python -m unittest discover -s tests -v
```

The suite checks session signing, the builder, password hashing, real HTTP login, overlapping booking refusal, owner approval, simulated payment and balances, watch alerts, messaging, password recovery, unauthorized payment, and CSRF blocking.

## Submission

Upload this entire folder to GitHub, including `server.py`, `patterns.py`, `db.py`, `static/`, `tests/`, `docs/`, and `presentation/`. **Do not upload** your personal demo database file if it contains actual user-created account data. Use the `docs/One_Page_Submission_Report.docx` and fill in your final **GitHub repository URL and prerecorded video URL**. Make the repository public or share the private repository with `zwxu@umich.edu` as collaborator.

## Local deployment note

The local server binds to `127.0.0.1` by default. For a classroom local network, set `DRIVESHARE_HOST=0.0.0.0` only if you understand the security implications; it is not recommended for public hosting. For fixed signed sessions across restarts, set a long random `DRIVESHARE_SECRET` environment variable. Never commit that secret.

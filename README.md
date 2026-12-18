# LabPulse

LabPulse is a local messaging prototype built for the WhisperChain+ coursework assignment. It explores how a lab can let members send one encrypted compliment per round, hide the sender’s name from recipients and still let moderators act on abuse reports.

[Project report and threat model](docs/Lab2_Report.pdf) · [Sample audit log](samples/audit_log_sample.jsonl) · [SQLite schema](schema.sql)

## How one round works

| Role | Action | Implementation |
| --- | --- | --- |
| Admin | Opens a round, locks submissions and releases the queued messages. | [Round management](rounds_tokens.py) |
| Sender | Requests one single-use PulsePass and encrypts a message for a recipient. | [Client](client.py) and [encryption](crypto_utils.py) |
| Recipient | Decrypts a released message locally and can send an encrypted report to the moderator. | [Messaging](messaging.py) and [reporting client](moderation_client.py) |
| Moderator | Reviews the report and can dismiss it or freeze future sends from the source. | [Moderation](moderation.py) |

The [Flask server](app.py) checks the [role](auth.py) of each signed-in account. The [audit log](audit.py) links events with SHA-256 hashes and omits usernames, message text and raw PulsePass values.

**Privacy limits.** The server authenticates senders, and timing and message size remain visible. The log verifier checks consistency within a file. It cannot detect replacement of the entire file with another valid chain. Use fictional data on localhost.

## Run the local demo

Use Python 3.11 or newer, Bash and curl. Run both terminals from the repository root. Start in a fresh copy with the default paths. **Running `seed_demo.py` resets the configured database and audit log.** The key setup commands also expect new key files.

### 1. Prepare the server in terminal 1

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python - <<'PY'
from pathlib import Path
from secrets import token_hex

template = Path(".env.example").read_text()
with Path(".env").open("x") as env:
    env.write(template.replace("replace-with-a-random-secret", token_hex(32)))
PY
```

Verify the bundled sample before starting the server. Expect `Audit log is valid and contains 32 entries.`

```bash
AUDIT_LOG_PATH=samples/audit_log_sample.jsonl python audit.py
```

```bash
python seed_demo.py
python app.py
```

### 2. Register keys in terminal 2

Keep this terminal open for the remaining steps. The seeded accounts share the demo password `Password123!`. Choose and remember a separate local password for each private key in `keys/`.

```bash
source .venv/bin/activate
SERVER="http://127.0.0.1:5001"
curl -sS "$SERVER/health" | python -m json.tool
python client.py setup-key postdoc.moderator
python client.py setup-key phd.recipient
```

### 3. Open a round and issue a PulsePass

Use separate session cookies for the admin and sender. The first round in a fresh database has ID `1`.

```bash
cookies=$(mktemp -d)
curl -sS -c "$cookies/admin" -H 'Content-Type: application/json' \
  -d '{"username":"pi.admin","password":"Password123!"}' "$SERVER/auth/login"
curl -sS -b "$cookies/admin" -H 'Content-Type: application/json' \
  -d '{"label":"Week 1"}' "$SERVER/admin/rounds"

curl -sS -c "$cookies/sender" -H 'Content-Type: application/json' \
  -d '{"username":"undergrad.sender","password":"Password123!"}' "$SERVER/auth/login"
curl -sS -b "$cookies/sender" -X POST "$SERVER/sender/tokens" | python -m json.tool
```

### 4. Send and release the message

Copy the `pulsepass` value from the last response. Enter the account password and the pass when prompted, choose the registered recipient and write a short test message.

```bash
python client.py send undergrad.sender
```

After submission succeeds, lock the round and then release it.

```bash
curl -sS -b "$cookies/admin" -X PATCH -H 'Content-Type: application/json' \
  -d '{"status":"LOCKED"}' "$SERVER/admin/rounds/1/status"
curl -sS -b "$cookies/admin" -X PATCH -H 'Content-Type: application/json' \
  -d '{"status":"RELEASED"}' "$SERVER/admin/rounds/1/status"
```

### 5. Read the message and review a test report

Use the account password and the matching local key password for each command. Select the released message and a flag category, then review the case as the moderator. Choose **Dismiss** to leave the sender active.

```bash
python client.py inbox phd.recipient
python moderation_client.py flag phd.recipient
python moderation_client.py moderate postdoc.moderator
```

Verify the live log in `logs/audit_log.jsonl` and remove the two temporary session files. Stop the server in terminal 1 with Ctrl+C.

```bash
python audit.py
rm -f "${cookies:?}/admin" "${cookies:?}/sender"
rmdir "$cookies"
```

## Implementation references

[Flask](https://flask.palletsprojects.com/) · [Werkzeug](https://werkzeug.palletsprojects.com/en/stable/utils/#module-werkzeug.security) · [Python](https://docs.python.org/3/) · [SQLite](https://www.sqlite.org/docs.html) · [cryptography](https://cryptography.io/en/stable/) · [pytest](https://docs.pytest.org/)

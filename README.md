# RailGuard

RailGuard is a local software prototype for scan review and tamper-evident evidence logging, prepared for SIH problem statement 26026. The active app is the root `main.py` API and root `index.html` console.

## Run locally

Use two PowerShell terminals from this folder.

**Terminal 1 — API**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

**Terminal 2 — web console**

```powershell
python -m http.server 8080 --bind 127.0.0.1
```

Open <http://127.0.0.1:8080>. The API docs are at <http://127.0.0.1:8000/docs>.

The console uses the same computer's port 8000 by default. To connect a hosted frontend to another API, add `?api=https://your-api-host` to the page URL. For a frontend on another origin, set `RAILGUARD_CORS_ORIGINS` to its comma-separated origin list before starting the API.

## What works

1. **API status:** `GET /health` reports whether the YOLO model or demo mode is active.
2. **Scan upload:** `POST /scan` accepts JPEG, PNG, and WebP images up to 20 MB, validates the file, and returns a result. Flagged events are added to the ledger.
3. **Evidence ledger:** `GET /chain` lists events and their SHA-256 links. A scan image itself is not kept; flagged records retain its SHA-256 digest with officer, location, time, item, and confidence.
4. **Integrity check:** `GET /verify` recomputes every block hash and checks the previous-block links.

The app creates `RailGuard.db` in this folder on first run. Set `RAILGUARD_DB_PATH` to use a different local SQLite file. Uploads are held only in a temporary directory while inference runs.

Run the ledger checks with `python -m unittest discover -s tests -v`.

## Detection modes

The repository does not include trained weights. Without `model.pt`, scans use a repeatable **mock** result derived from the uploaded file's SHA-256 hash. The mock does not inspect image pixels and cannot detect weapons, narcotics, explosives, or chemical traces. It exists only to exercise the interface and ledger flow.

To load a YOLO model, install the optional `ultralytics` package and place a compatible `model.pt` beside `detector.py` (or set `RAILGUARD_MODEL_PATH`). The current integration treats the model's highest-confidence detection as a flagged event. Confirm that your training labels and model are suitable before using its output.

The SQLite ledger is a single-machine hash chain. It demonstrates tamper detection but is not a distributed blockchain, certified scanner, or production security system.

## Project files

```text
main.py          FastAPI endpoints and image validation
detector.py      YOLO integration and mock fallback
blockchain.py    SQLite ledger, SHA-256 linking, and verification
index.html       Responsive officer console
requirements.txt Runtime dependencies
samples/         Synthetic mock-mode demo inputs
screenshots/     Captures from the running app
```

The folder also contains older duplicate copies under `backend/`, `frontend/`, and `RailRaksha/`. They are retained locally for reference; the root files above are the maintained app and the legacy copies are excluded from this repository upload.

## Screenshots

These were captured from the running local app in Chromium with a clean demo ledger.

![RailGuard dashboard and ledger integrity](screenshots/01-dashboard.png)

![Flagged scan recorded in the ledger](screenshots/02-flagged-scan.png)

![Clear scan leaves the ledger unchanged](screenshots/03-clear-scan.png)

![Responsive mobile console](screenshots/04-mobile-console.png)

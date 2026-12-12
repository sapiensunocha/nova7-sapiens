# XELTIS Connect Box

Edge gateway for the XELTIS mineral intelligence platform. Runs on industrial edge computers, collects instrument readings, stores them locally with AES-256 encryption, and syncs to the XELTIS cloud when connectivity is available.

## Supported Hardware

Any Linux-based edge computer with Docker installed.

**Minimum specs:** Raspberry Pi 4 (4 GB RAM) or industrial PC equivalent.

**Tested on:** Simulator only — physical edge hardware validation required before field deployment.

## Architecture

| Container | Role |
|---|---|
| `data-bridge` | Flask API (port 7778) — receives readings, validates, stores locally |
| `cloud-sync` | Periodic upload to XELTIS cloud with exponential backoff |
| `health-monitor` | Disk / CPU / DB integrity / cloud connectivity checks every 60 s |
| `update-manager` | ED25519-signed software updates every 24 h |

## Setup

```bash
bash setup_connectbox.sh
```

The script:
1. Generates a fresh AES-256 encryption key (Fernet).
2. Writes `.env` with `ENCRYPTION_KEY`, `DEVICE_ID`, `CLOUD_ENDPOINT`.
3. Pulls Docker images and starts all services.

**After setup:** edit `.env` and set `PROJECT_ID` to your XELTIS project identifier before the first sync.

## API Endpoints (port 7778)

| Method | Path | Description |
|---|---|---|
| GET | `/status` | System status, storage stats, last sync |
| POST | `/readings` | Submit instrument reading |
| POST | `/submit/manual` | Submit manual field observation |
| GET | `/readings/pending` | Readings awaiting sync |
| GET | `/readings/synced` | Count of synced readings |
| POST | `/sync/trigger` | Force immediate cloud sync |
| GET | `/devices` | List registered local devices |
| POST | `/workflow/checkpoint` | Record a workflow checkpoint |

## Security Notes

- `ENCRYPTION_KEY` is generated locally and never sent to the cloud.
- Replace the placeholder `XELTIS_PUBLIC_KEY_ED25519` in `update_manager.py` with the real signing key before production deployment.
- The `.env` file contains your encryption key — do not commit it to version control.

## Stopping

```bash
docker-compose down
```

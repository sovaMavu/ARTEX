# Deploying the engines

Two engines from this repo, each on its own VPS with its own database, secrets and egress address:

| Engine | Image | Compose | Hostname (example) | Runs |
| --- | --- | --- | --- | --- |
| `engine-vakt` | `ghcr.io/sovamavu/artex-vakt`, `ghcr.io/sovamavu/artex-web-runner` | `deploy/vakt/docker-compose.yml` | `vakt.webtoget.no` | Always |
| `engine-sec` | `ghcr.io/sovamavu/artex-sec` | `deploy/sec/docker-compose.yml` | `sikkerhet.webtoget.no` | Only while an order is approved or running |

The images are built by `.github/workflows/engine-images.yml` on every push to `main` that touches the engine, and
tagged `main` and the commit sha. Pin a sha with `ENGINE_IMAGE_TAG` to hold a version.

The API they serve is in [engine-api.md](engine-api.md).

## 1. The VPS

- Ubuntu 24.04 LTS, 2 vCPU and 4 GB RAM for `engine-vakt` (headless renders are the heavy part), 2 vCPU and 4 GB
  for `engine-sec`. A fixed IPv4 address for each; the Sikkerhetssjekk authorisation names `engine-sec`'s.
- Before `engine-sec` takes its first order, read the provider's acceptable-use policy and confirm that authorised
  security testing from it is allowed.
- Firewall: 22 (SSH, keys only), 80 and 443 in; everything out.

```sh
apt-get update && apt-get install -y ca-certificates curl
curl -fsSL https://get.docker.com | sh
mkdir -p /opt/engine && cd /opt/engine
# copy deploy/ from this repo here (git clone, or scp the folder)
```

## 2. DNS

An `A` record for the engine's hostname to the VPS address. Caddy gets the certificate on first start.

## 3. Settings

```sh
cd /opt/engine
cp vakt/.env.example vakt/.env && chmod 600 vakt/.env   # or sec/
openssl rand -hex 32      # POSTGRES_PASSWORD, ENGINE_SECRET, RUNNER_TOKEN: one each
openssl rand -base64 32   # SCOPE_KEY (vakt only)
```

- `ENGINE_SECRET` also goes into the platform's encrypted secrets table (`engine_vakt_secret` or
  `engine_sec_secret`), and the engine's address into the platform's `ENGINE_VAKT_URL` or `ENGINE_SEC_URL`.
- `OPENROUTER_API_KEY` is the platform's own OpenRouter key.

For `engine-vakt`, three more things make sure that alerts arrive. Each is off while its line in `.env` is empty:

- `POKE_URL=https://app.webtoget.no/api/v1/internal/engine-poke`: the engine tells the platform at once when a site goes
  down. Without it the alert waits for the platform's next read.
- `HEARTBEAT_URL`: make a check at Healthchecks.io or a similar service with a period of 1 minute and a grace time of
  10, and paste its address here. That service alerts you when the engine or the whole server stops.
- `ALERT_RESEND_API_KEY`, `ALERT_TO` and `ALERT_FROM`: the engine e-mails you itself when the platform has not read the
  feed for 15 minutes. Use a Resend key of its own with sending access only, and a sender on a domain verified there.

Deploy the engine before a platform version that sends new settings: the engine refuses keys it does not know.

## 4. Start and prove it

```sh
docker compose -f vakt/docker-compose.yml --env-file vakt/.env pull
docker compose -f vakt/docker-compose.yml --env-file vakt/.env up -d
docker compose -f vakt/docker-compose.yml --env-file vakt/.env ps
```

From any machine with Node 20 or newer and this repo:

```sh
ENGINE_URL=https://vakt.webtoget.no ENGINE_SECRET=<the secret> node scripts/engine-smoke.mjs health
ENGINE_URL=… ENGINE_SECRET=… node scripts/engine-smoke.mjs refuse     # every line «ok»
curl -s -o /dev/null -w '%{http_code}\n' https://vakt.webtoget.no/        # 404: only /engine/v1 is open
```

## 5. The console

The console listens on the VPS's localhost only, with a password (`ARTEX_REQUIRE_AUTH=1`):

```sh
ssh -L 8787:127.0.0.1:8787 root@<vps>
# then open http://127.0.0.1:8787 in a browser on your own machine; first start: docker compose logs artex
# shows how to set the admin password (reset-password.sh)
```

## 6. Updates, rotation and backups

- Update: `docker compose … pull && docker compose … up -d`. The database migrates on start.
- Rotate the engine secret: put the new one in `ENGINE_SECRET_NEXT`, restart, change the platform's secret, then move
  it to `ENGINE_SECRET` and empty `ENGINE_SECRET_NEXT`.
- Backup: `docker compose … exec postgres pg_dump -U artex artex | gzip > /root/artex-$(date +%F).sql.gz`, daily by
  cron, copied off the host.
- `engine-sec` between orders: `docker compose -f sec/docker-compose.yml --env-file sec/.env stop`, and `start` when
  staff approves an order. Its data stays.

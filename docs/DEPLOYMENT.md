# Deployment Guide (VPS / India Region + Docker + Caddy HTTPS)

## 1. Provision Server (India Region Recommended)

To align with CERT-In 180-day log localization and DPDP Act sovereignty preferences, provision a Linux VPS in an Indian region (e.g., Mumbai `ap-south-1` or Bengaluru/Hyderabad):
- Ubuntu 24.04 LTS, 2 vCPU, 4 GB RAM, encrypted block volume.
- Open firewall ports `80` and `443` only (restrict SSH `22` to admin IP/VPN).

## 2. Configure Secrets

```bash
git clone <your-repo-url> forensight && cd forensight
cp .env.example .env
python3 -c "import os, base64; print('FORENSIGHT_MASTER_KEY=' + base64.b64encode(os.urandom(32)).decode())"
python3 -c "import secrets; print('FORENSIGHT_SESSION_SECRET=' + secrets.token_urlsafe(48))"
```

Update `.env`:
- `FORENSIGHT_ENV=production`
- `COOKIE_SECURE=true`
- `FORENSIGHT_BASE_URL=https://forensight.yourdomain.in`
- `DATABASE_URL=postgresql+psycopg://forensight:<strong-password>@postgres:5432/forensight`
- Paste the generated `FORENSIGHT_MASTER_KEY` and `FORENSIGHT_SESSION_SECRET`.

## 3. Reverse Proxy with Automatic HTTPS (Caddy)

Example `Caddyfile`:

```caddyfile
forensight.yourdomain.in {
    reverse_proxy 127.0.0.1:8000
    encode gzip
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
    }
}
```

## 4. Backups

- **Database:** Schedule daily `pg_dump` backups encrypted with `age` or GPG to an India-region object store.
- **Evidence Store:** Back up the `forensight_data` Docker volume (`/app/data/evidence_store`). Files inside are already AES-256-GCM encrypted.
- **Key Backup:** Store `FORENSIGHT_MASTER_KEY` in a separate password manager / KMS — without it, backed-up evidence cannot be decrypted.

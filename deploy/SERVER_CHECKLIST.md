# Own-server checklist (device trust phase)

- Only the proxy listens publicly (443). App binds to 127.0.0.1:8000; PostgreSQL to localhost/private only.
- Host firewall: default deny inbound; allow 443 (and SSH from your own IP only, key-based).
- The device CA **private key stays offline on your own computer**. The server only holds `device-ca.crt`.
- Set `PROXY_SHARED_SECRET` identically for proxy and app (random, 32+ bytes) via a root-only env file.
- The app must not be reachable except through the proxy (otherwise the fingerprint header could be forged; the shared secret is the second defence).
- Full-disk encryption, automatic security updates, and backups stored off the server.
- Revocation: revoke in the app (immediate). Optionally also block the certificate serial at the proxy.
- Recovery if all devices are lost: sign a new device request with the offline CA and run `device_admin.py create-device` on the server.

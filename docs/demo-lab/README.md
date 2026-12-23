# Local demo lab

This lab runs OWASP Juice Shop locally so you can test moprix without scanning a public system.

## Requirements

- Docker Engine and Docker Compose plugin.
- Python 3.11+ with moprix installed, or the standalone Windows executable.

## Start the target

From this directory:

```bash
docker compose up -d
docker compose ps
```

Juice Shop is exposed only on the local loopback interface at `http://127.0.0.1:3000`. It is intentionally vulnerable and must not be exposed to a public network.

## Run moprix

In another terminal:

```bash
moprix headers http://127.0.0.1:3000 -o headers-demo.pdf
moprix web http://127.0.0.1:3000 -o web-demo.pdf
moprix crawl http://127.0.0.1:3000 --max-pages 20 --max-depth 2 --max-requests 30 --delay 1 -o crawl-demo.pdf
moprix ports 127.0.0.1 -p 3000 --timeout 1 -o ports-demo.pdf
```

The exact observations can vary with the Juice Shop image version and its HTTP responses. Do not expect a fixed number of findings.

## Stop and remove the lab

```bash
docker compose down
```

To remove the downloaded image as well:

```bash
docker image rm bkimminich/juice-shop:latest
```

## Safety and scope

- The container port is bound to `127.0.0.1`, not all network interfaces.
- Do not change the binding to `0.0.0.0` on an internet-connected machine.
- The lab is deliberately vulnerable and is for local learning/testing only.
- moprix performs bounded reconnaissance; it does not exploit Juice Shop vulnerabilities or submit forms.

# A.M.N: Advanced Monitoring for Networks

A.M.N finds the devices on your home network, checks them for common security problems, and explains what it found in plain language.

It runs entirely on your own computer. There is no cloud account, no online database, and scan results never leave your machine.

![Scan results](docs/screenshots/scanning.png)

## What it does

- **Finds devices** with ping and UPnP, then checks the computer's ARP table for devices that ignored ping.
- **Identifies them** using open ports, web pages and UPnP details. It also looks up makers by hardware (MAC) address and listens for names and models over mDNS.
- **Shows what changed** since the last scan, including new, missing and returning devices, address changes, and ports that opened or stopped answering.
- **Flags risks** such as exposed services, readable firmware versions and, in the practice lab only, default passwords.
- **Scores each device** green, yellow, red or grey (not enough information), and shows steps for fixing each problem.
- **Saves everything locally**: the latest details of each device, plus past alerts and report summaries, in one database file.

| Dashboard | How to fix |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![How to fix](docs/screenshots/vulnerabilities.png) |

The screenshots show the simulated lab, not a real network.

## Run it

You need [Node.js](https://nodejs.org) 22.13 or newer.

```sh
git clone https://github.com/Blazar70/A.M.N.git
cd A.M.N
npm install
npm start
```

Open http://localhost:3000. There is no account to create: only this computer can open the app.

### Try the practice lab

The lab uses [Docker](https://www.docker.com) to imitate a camera, a smart plug, a smart lock and a router, with weak settings on purpose. It is the safe way to see the scanner find problems.

```sh
docker compose -f lab/docker-compose.yml up --build -d
```

Choose the simulated scan on the Scanner page. To stop the lab:

```sh
docker compose -f lab/docker-compose.yml down
```

### Scan a real network

Choose the real scan on the Scanner page. **Only scan networks you own or have permission to test.** A real scan looks for devices and open ports. It never tries a password.

## How a scan works

```mermaid
flowchart LR
  A[Discover<br>ping, UPnP, ARP] --> B[Probe<br>ports, HTTP and HTTPS pages]
  B --> C[Identify<br>mDNS names and models, MAC makers, type, firmware]
  C --> D[Check<br>exposed services, firmware]
  D --> E["Score<br>green, yellow, red, grey (not enough information)"]
  E --> F[(Local database)]
  F --> G[Dashboard, alerts, reports]
```

## Security choices

| Risk | What A.M.N does |
|---|---|
| Others on the network opening the app | The server listens on this computer only (127.0.0.1) |
| Another website in the same browser controlling it | API calls are refused unless they come from the app's own pages, and requests that reach it under another domain name are refused (DNS rebinding) |
| A scanned device sending hostile text | Device names and banners are escaped before they are shown |
| A scanned device redirecting the scanner elsewhere | UPnP links are followed only to the device that sent them, redirects are ignored, and replies are capped in size |
| The browser contacting other sites | A Content Security Policy limits pages to the app itself |
| Secrets in the code | There are none: no accounts, keys or online services |

## Limits

- You start each scan by hand. A sleeping device can show as not answering, and a phone that changes its private MAC address can appear as a new device.
- A.M.N treats two networks that use the same address range as one network.
- It scans one /24 IPv4 network and examines up to 30 devices per scan. It can miss devices that ignore ping and UPnP and have no ARP entry. A device that left moments before the scan can still appear online.
- Real scans have been tested on Windows only.
- A real scan never shows red because it never tries a password.
- Some devices share no name or model over mDNS. A name alone does not establish the device type.
- Private MAC addresses hide the maker from the lookup. A regular MAC address may identify the network chip maker instead of the device maker. Knowing the maker alone does not mean a device is safe.
- Firmware is compared against a small built-in list that covers the lab devices, so most real devices show an unknown firmware status.
- There is no login, so anyone who uses this computer can open the app. Do not put it behind a public web address.
- It is a learning project, not a replacement for a professional security assessment.

## Built with

Node.js with built-in SQLite, Express, and plain HTML, CSS and JavaScript. Tested with Jest, Supertest and Playwright.

The MAC address maker list comes from `oui-data` (BSD-2-Clause).

```sh
npm run test:unit         # scoring, link safety, report numbers
npm run test:integration  # access control, API
npm run test:system       # browser tests; needs the app and the lab running
```

## Background

A.M.N began as a university group project and was later rebuilt to run fully locally.

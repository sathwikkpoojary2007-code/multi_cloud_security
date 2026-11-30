# MultiCloudSecurity - Global Hosting & Real-World Cloud Scanning Guide

This guide explains how to host MultiCloudSecurity globally so teammates on other laptops can access the dashboard, scan real cloud storage buckets across providers, and apply live security fixes.

---

## 1. Quick Access Options for Other Laptops

### Option A: Local Wi-Fi / LAN Access (Immediate)
If teammates are connected to the same Wi-Fi or local network:
1. Start the server on the host laptop using `host.bat` (or `python -m dashboard.app`).
2. The server binds to `0.0.0.0:8000` and displays:
   ```text
   Local access:    http://localhost:8000
   Network access:  http://192.168.x.x:8000 (from other laptops)
   ```
3. Other laptops can simply open `http://<HOST_IP>:8000` in their browser and sign in.

---

### Option B: Instant Global Public HTTPS URL (Cloudflare Tunnel - Recommended)
If teammates are on different Wi-Fi networks, at home, or anywhere in the world:
1. Start the server on the host machine:
   ```powershell
   python -m dashboard.app
   ```
2. In a second terminal, run a free Cloudflare Quick Tunnel (no account required, no router port forwarding needed):
   ```powershell
   winget install Cloudflare.cloudflared
   cloudflared tunnel --url http://localhost:8000
   ```
3. Cloudflare will output a public HTTPS URL like:
   ```text
   https://random-assigned-name.trycloudflare.com
   ```
4. Share this link with teammates. They can open it on their laptops, tablets, or phones from anywhere in the world.

---

## 2. Cloud Platform Deployment (Permanent Global Hosting)

### Deploying on Render (Free Web Service)
1. Push this repository to GitHub or GitLab.
2. Sign in to [Render.com](https://render.com).
3. Click **New +** -> **Web Service** and select your repository.
4. Render will auto-detect the configuration (`render.yaml` or `Dockerfile`):
   - **Environment**: Python (or Docker)
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `python -m dashboard.app`
5. Add a Persistent Disk (under Disks in the Render dashboard):
   - **Mount Path**: `/app/data`
   - **Size**: 1 GB
6. Click **Deploy Web Service**.
7. Render provisions a public HTTPS URL (e.g. `https://multicloudsecurity.onrender.com`).
8. In the Render Shell tab, provision your first administrator:
   ```bash
   python -m dashboard.admin create-admin
   ```

---

### Deploying with Docker / Docker Compose (AWS EC2 / Azure VM / VPS)
On an Ubuntu / Debian / Linux cloud VM:
```bash
# 1. Clone repository
git clone <your-repo-url> MultiCloudSecurity
cd MultiCloudSecurity

# 2. Build and start with Docker Compose
docker compose up -d

# 3. Create administrator account inside container
docker compose exec multicloudsecurity python -m dashboard.admin create-admin
```
The dashboard is now running and reachable at `http://<VM_PUBLIC_IP>:8000`.

---

## 3. How to Scan, Test, and Fix Real Cloud Buckets

### Step 1: Configure Provider Credentials
1. Open the dashboard and sign in.
2. Go to **Service Connections** (`/connections`).
3. Enter your API credentials for each cloud service:
   - **AWS S3**: Enter Access Key ID, Secret Access Key, and Default Region (or enter an IAM role ARN or profile).
   - **Azure Storage**: Enter Subscription ID, Tenant ID, Client ID, and Client Secret.
   - **Cisco Meraki**: Enter your Meraki Dashboard API Key.
   - **Cloudflare**: Enter your Scoped API Token.
4. Click **Save & test** to verify API connectivity.

---

### Step 2: Target a Specific Real Bucket or Resource
You can scan the entire account with **Scan resources**, or target an individual bucket directly:
1. In **Cloud Resources** or the **Dashboard**, click **+ Add & Scan Resource**.
2. Select the cloud provider (e.g. **AWS S3 Bucket** or **Azure Storage Account**).
3. Enter the exact resource name:
   - For AWS: Enter the bucket name (e.g., `sathwik69-shreeshanth-vikas-02prakhyath`) and optional region.
   - For Azure: Enter the storage account name (e.g., `multicloudazure69`) and optional resource group.
4. Click **Scan & Add Resource**.
5. MultiCloudSecurity directly queries the provider's live API, evaluates exposure, encryption, risk score, ML risk band, and CIS/NIST benchmarks, and adds it to the active inventory.

---

### Step 3: Approve & Apply Real Cloud Fix
1. On the resource detail page, inspect the findings:
   - E.g. `AWS-S3-001: S3 Block Public Access is not fully enabled`.
2. Click **AI-assisted auto-fix** (or **Manual change**).
3. The confirmation modal will display the exact impact of the change.
4. Check **I authorize this change**.
5. Enter your **Admin Password** (used for verification across all laptops and browsers).
6. Click **Verify and fix**.
7. The system:
   - Calls the cloud provider's API (e.g., AWS S3 `put_public_access_block` to enable all four Block Public Access controls).
   - Automatically rescans the live cloud resource to verify the updated state.
   - Records the audit log and updates the dashboard status to **VERIFIED / SECURE**.

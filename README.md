# Python ARP Spoofer & Sniffer

A Python-based network tool that performs ARP Spoofing (Man-in-the-Middle attacks) to intercept network traffic between a target and a gateway. It includes features for sniffing DNS queries, capturing HTTP credentials, and performing Denial of Service (DoS) attacks.

> **LEGAL DISCLAIMER**: This tool is for **educational purposes only**. Do not use this against networks or devices you do not own or do not have explicit permission to test. The author is not responsible for any misuse.

## Features

* **ARP Spoofing:** Trick the target and gateway into routing traffic through your machine.
* **Packet Sniffer (HTTP & DNS):**
    * Logs visited domains (DNS queries).
    * Logs insecure HTTP URLs.
    * Intercepts HTTP POST data (potential logins/passwords).
* **DoS Mode:** Cuts off the target's internet connection by disabling packet forwarding.
* **Cross-Platform:** Automatically handles IP Forwarding settings for Windows, Linux, and macOS.
* **Exit:** Restores ARP tables and system IP forwarding settings upon stopping (Ctrl+C).

---

## Prerequisites

### 1. Python
You need **Python 3.x** installed on your system.
* [Download Python](https://www.python.org/downloads/)

### 2. Network Drivers (Windows Only)
If you are on **Windows**, you must install **Npcap** for Scapy to sniff packets.
* Download [Npcap](https://npcap.com/#download).
* **Important:** During installation, ensure you check the box **"Install Npcap in WinPcap API-compatible Mode"**.

---

## Installation

1.  **Download/Clone the repository** to your local machine.
2.  **Open a terminal** in the project folder.
3.  **(Optional but Recommended) Create a Virtual Environment**:
    ```bash
    python -m venv .venv
    ```
    * *Windows:* `.venv\Scripts\activate`
    * *Linux/Mac:* `source .venv/bin/activate`
4.  **Install Dependencies**:
    This script relies on `scapy`.
    ```bash
    pip install scapy
    ```

---

## How to Run 

**Note:** This script requires **Administrator/Root** privileges to modify network interfaces and send forged packets.

### Linux
1.  Open your terminal.
2.  Run the script with `sudo`:
    ```bash
    sudo python script.py
    ```
    *(If using a virtual environment, ensure you run the python executable inside that env, or use `sudo -E python script.py` if the env is active).*

### Windows
1.  Search for **Command Prompt** or **PowerShell** in the Start menu.
2.  Right-click and select **Run as Administrator**.
3.  Navigate to the script folder and run:
    ```cmd
    python script.py
    ```

### macOS
1.  Open your **Terminal**.
2.  Run the script with `sudo`:
    ```bash
    sudo python script.py
    ```

---

## Usage Guide

Once the script is running, follow the on-screen prompts:

1.  **Target IP:**
    Enter the IP address of the device you want to intercept (e.g., `192.168.1.15`).

2.  **Gateway IP:**
    Enter the IP address of the router/gateway or the IP you want to spoof (e.g., `192.168.1.1`).

3.  **Select Mode:**
    * **Mode 1 (Sniffer):** Enables IP forwarding. The target will maintain internet access, but you will see their DNS requests and HTTP traffic in your terminal.
    * **Mode 2 (DoS):** Disables IP forwarding. The target will lose internet connectivity immediately.

4.  **Stopping the Attack:**
    Press `Ctrl + C` at any time. The script will:
    * Re-arp (restore) the target and gateway tables to their original state.
    * Reset your system's IP forwarding setting.

---

## Troubleshooting

* **"Script must be run as Root/Administrator"**: You did not start your terminal with admin privileges. See "How to Run" above.
* **Scapy errors on Windows**: Ensure Npcap is installed with "WinPcap API-compatibility" enabled.
* **"Could not find Target/Gateway MAC"**:
    * Ensure the IPs are correct.
    * Ensure you are on the same Wi-Fi/Ethernet network as the target.
    * Firewalls on the target device might be blocking ARP requests.
* **Internet cuts out on host machine**: This is normal during the attack in some configurations, as your network card is handling heavy spoofed traffic.

# Network Scanner

A modern, Python-based network scanner built with FastAPI and a responsive web frontend. This tool scans your local network to discover connected devices, providing details like IP address, MAC address, Hostname, Vendor, Device Type, and OS estimation.

## Features

-   **Auto-detect Network**: Automatically detects your local network range.
-   **Device Discovery**: Finds all devices connected to the network.
-   **Detailed Info**: Retrieves IP, MAC, Hostname, and Vendor.
-   **Active Fingerprinting**: Estimates Device Type (Mobile, Laptop, IoT) and OS (Windows, Linux, iOS) using TTL and Port scanning.
-   **Visualizations**: Displays a doughnut chart of device types.
-   **Modern UI**: Clean interface with scanning animations.

## Tech Stack

-   **Backend**: Python, FastAPI, Scapy, Uvicorn
-   **Frontend**: HTML, CSS, JavaScript, Chart.js
-   **Networking**: ARP Scanning, ICMP Ping, Port Scanning, MAC Vendor Lookup

## Installation

1.  **Clone the repository**:
    ```bash
    git clone <repository-url>
    cd Network_Scanner
    ```

2.  **Create a virtual environment**:
    ```bash
    python -m venv venv
    ```

3.  **Activate the virtual environment**:
    -   **Windows**:
        ```powershell
        .\venv\Scripts\activate
        ```
    -   **Mac/Linux**:
        ```bash
        source venv/bin/activate
        ```

4.  **Install dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

## Usage

1.  **Start the server**:
    ```bash
    python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
    ```
    *Note: You might need to run this as Administrator/Root depending on your OS permissions for network scanning.*

2.  **Open the application**:
    Open your browser and navigate to [http://localhost:8000](http://localhost:8000).

3.  **Scan**:
    -   Leave the input empty to auto-detect your network.
    -   Or enter a specific range (e.g., `192.168.1.1/24`).
    -   Click **Scan Network**.

## License

MIT

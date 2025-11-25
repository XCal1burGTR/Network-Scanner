let vendorChart = null;

async function startScan() {
    const ipRange = document.getElementById('ipRange').value;
    const scanBtn = document.getElementById('scanBtn');
    const loading = document.getElementById('loading');
    const results = document.getElementById('results');
    const deviceList = document.getElementById('deviceList');
    const totalDevices = document.getElementById('totalDevices');

    // Reset UI
    scanBtn.disabled = true;
    loading.classList.remove('hidden');
    results.classList.add('hidden');
    deviceList.innerHTML = '';

    try {
        let url = '/api/scan';
        if (ipRange) {
            url += `?ip_range=${encodeURIComponent(ipRange)}`;
        }

        const response = await fetch(url);
        if (!response.ok) {
            throw new Error(`Scan failed: ${response.statusText}`);
        }
        const data = await response.json();

        renderResults(data.devices);
        totalDevices.textContent = data.count;
        results.classList.remove('hidden');

    } catch (error) {
        alert(`Error: ${error.message}`);
    } finally {
        scanBtn.disabled = false;
        loading.classList.add('hidden');
    }
}

function renderResults(devices) {
    const deviceList = document.getElementById('deviceList');
    const types = {};

    devices.forEach(device => {
        // Populate Table
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${device.ip}</td>
            <td>${device.mac}</td>
            <td>${device.hostname}</td>
            <td>${device.vendor}</td>
            <td>${device.type}</td>
            <td>${device.os}</td>
        `;
        deviceList.appendChild(row);

        // Count Types for Chart
        const type = device.type || 'Unknown';
        types[type] = (types[type] || 0) + 1;
    });

    renderChart(types);
}

function renderChart(vendorData) {
    const ctx = document.getElementById('vendorChart').getContext('2d');

    if (vendorChart) {
        vendorChart.destroy();
    }

    vendorChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: Object.keys(vendorData),
            datasets: [{
                data: Object.values(vendorData),
                backgroundColor: [
                    '#2563eb', '#3b82f6', '#60a5fa', '#93c5fd', '#bfdbfe',
                    '#1d4ed8', '#1e40af', '#1e3a8a'
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'right'
                },
                title: {
                    display: true,
                    text: 'Device Types'
                }
            }
        }
    });
}

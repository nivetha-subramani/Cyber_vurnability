document.addEventListener('DOMContentLoaded', async function() {
    try {
        const response = await fetch('/get_cve_list');
        const data = await response.json();

        // Populate CVE dropdown
        const select = document.getElementById('cveSelect');
        data.cve_list.forEach(cve => {
            const option = document.createElement('option');
            option.value = cve.description;
            option.textContent = `${cve.id}: ${cve.description.substring(0,100)}...`;
            select.appendChild(option);
        });

        // Dataset stats
        document.getElementById('datasetStats').innerHTML = `
            <p>Total CVEs: ${data.total_cves}</p>
            <p>Latest Update: ${new Date().toLocaleDateString()}</p>
        `;

        createVulnBarChart(data.vulnerability_stats);
        createTrendChart(data.year_trends);

    } catch(e) { console.error(e); }
});

document.getElementById('cveSelect').addEventListener('change', e => {
    document.getElementById('vulnText').value = e.target.value;
});

document.getElementById('analysisForm').addEventListener('submit', async function(e){
    e.preventDefault();
    const text = document.getElementById('vulnText').value;
    if(!text.trim()){ alert('Enter text'); return; }
    const response = await fetch('/analyze', {
        method:'POST',
        headers:{'Content-Type':'application/json'},
        body: JSON.stringify({text})
    });
    const result = await response.json();
    displayResults(result);
});

// Chart.js functions: createVulnBarChart, createTrendChart, displayResults
// Use the same code you already have for charts and result cards


/* =====================================================
   FIRMVAULT - DYNAMIC SECURITY ANALYSIS CHARTS
   Uses actual firmware analysis results
   Requires Chart.js
   ===================================================== */

"use strict";

const FirmVaultCharts = (() => {

    const activeCharts = {};

    const colors = {
        critical: "#ff4d67",
        high: "#ff914d",
        medium: "#f5c451",
        low: "#39c995",
        primary: "#477bff",
        purple: "#9168ff",
        text: "#a9b9d2",
        grid: "rgba(155, 170, 195, 0.12)"
    };

    function getSeverityCounts(vulnerabilities = []) {
        const counts = {
            Critical: 0,
            High: 0,
            Medium: 0,
            Low: 0
        };

        vulnerabilities.forEach(item => {
            const severity = String(
                item.severity ||
                item.cvss_severity ||
                item.baseSeverity ||
                "Unknown"
            ).toLowerCase();

            if (severity.includes("critical")) counts.Critical++;
            else if (severity.includes("high")) counts.High++;
            else if (severity.includes("medium")) counts.Medium++;
            else if (severity.includes("low")) counts.Low++;
        });

        return counts;
    }

    function destroyChart(canvasId) {
        if (activeCharts[canvasId]) {
            activeCharts[canvasId].destroy();
            delete activeCharts[canvasId];
        }
    }

    function createSeverityBar(canvasId, vulnerabilities = []) {
        const canvas = document.getElementById(canvasId);

        if (!canvas || typeof Chart === "undefined") return;

        destroyChart(canvasId);

        const counts = getSeverityCounts(vulnerabilities);

        activeCharts[canvasId] = new Chart(canvas, {
            type: "bar",
            data: {
                labels: ["Critical", "High", "Medium", "Low"],
                datasets: [{
                    label: "Vulnerability Findings",
                    data: [
                        counts.Critical,
                        counts.High,
                        counts.Medium,
                        counts.Low
                    ],
                    backgroundColor: [
                        colors.critical,
                        colors.high,
                        colors.medium,
                        colors.low
                    ],
                    borderRadius: 7,
                    borderSkipped: false
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    }
                },
                scales: {
                    x: {
                        ticks: { color: colors.text },
                        grid: { display: false }
                    },
                    y: {
                        beginAtZero: true,
                        ticks: {
                            color: colors.text,
                            precision: 0
                        },
                        grid: { color: colors.grid }
                    }
                }
            }
        });
    }

    function createSeverityDoughnut(canvasId, vulnerabilities = []) {
        const canvas = document.getElementById(canvasId);

        if (!canvas || typeof Chart === "undefined") return;

        destroyChart(canvasId);

        const counts = getSeverityCounts(vulnerabilities);

        activeCharts[canvasId] = new Chart(canvas, {
            type: "doughnut",
            data: {
                labels: ["Critical", "High", "Medium", "Low"],
                datasets: [{
                    data: [
                        counts.Critical,
                        counts.High,
                        counts.Medium,
                        counts.Low
                    ],
                    backgroundColor: [
                        colors.critical,
                        colors.high,
                        colors.medium,
                        colors.low
                    ],
                    borderColor: "#121e33",
                    borderWidth: 4,
                    hoverOffset: 7
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "68%",
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: {
                            color: colors.text,
                            padding: 17,
                            usePointStyle: true
                        }
                    }
                }
            }
        });
    }

    function createComponentBar(canvasId, components = []) {
        const canvas = document.getElementById(canvasId);

        if (!canvas || typeof Chart === "undefined") return;

        destroyChart(canvasId);

        const labels = [];
        const values = [];

        components.forEach(component => {
            const name = component.name ||
                         component.component ||
                         component.software ||
                         "Unknown";

            const findings = Array.isArray(component.vulnerabilities)
                ? component.vulnerabilities.length
                : Number(component.vulnerability_count || 0);

            labels.push(name);
            values.push(findings);
        });

        activeCharts[canvasId] = new Chart(canvas, {
            type: "bar",
            data: {
                labels,
                datasets: [{
                    label: "Associated CVE Findings",
                    data: values,
                    backgroundColor: colors.primary,
                    borderRadius: 6
                }]
            },
            options: {
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: {
                        beginAtZero: true,
                        ticks: {
                            color: colors.text,
                            precision: 0
                        },
                        grid: { color: colors.grid }
                    },
                    y: {
                        ticks: { color: colors.text },
                        grid: { display: false }
                    }
                }
            }
        });
    }

    function createSummary(canvasId, vulnerabilities = []) {
        const counts = getSeverityCounts(vulnerabilities);

        const total = Object.values(counts)
            .reduce((sum, value) => sum + value, 0);

        const elements = {
            total: document.getElementById("totalVulnerabilities"),
            critical: document.getElementById("criticalCount"),
            high: document.getElementById("highCount"),
            medium: document.getElementById("mediumCount"),
            low: document.getElementById("lowCount")
        };

        if (elements.total) elements.total.textContent = total;
        if (elements.critical) elements.critical.textContent = counts.Critical;
        if (elements.high) elements.high.textContent = counts.High;
        if (elements.medium) elements.medium.textContent = counts.Medium;
        if (elements.low) elements.low.textContent = counts.Low;
    }

    function render(data = {}) {
        const vulnerabilities = Array.isArray(data.vulnerabilities)
            ? data.vulnerabilities
            : [];

        const components = Array.isArray(data.components)
            ? data.components
            : [];

        createSummary("severitySummary", vulnerabilities);

        createSeverityBar(
            "severityBarChart",
            vulnerabilities
        );

        createSeverityDoughnut(
            "severityDoughnutChart",
            vulnerabilities
        );

        createComponentBar(
            "componentBarChart",
            components
        );
    }

    return {
        render,
        getSeverityCounts,
        createSeverityBar,
        createSeverityDoughnut,
        createComponentBar,
        createSummary
    };

})();

window.FirmVaultCharts = FirmVaultCharts;

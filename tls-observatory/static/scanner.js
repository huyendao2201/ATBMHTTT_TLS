document.addEventListener("DOMContentLoaded", () => {
    const inputTarget = document.getElementById("inputTarget");
    const btnScan = document.getElementById("btnScan");
    const chkRescan = document.getElementById("chkRescan");
    const loadingCard = document.getElementById("loadingCard");
    const loadingText = document.getElementById("loadingText");
    const loadingSubtext = document.getElementById("loadingSubtext");
    const resultsCard = document.getElementById("resultsCard");
    const errorCard = document.getElementById("errorCard");
    const errorText = document.getElementById("errorText");

    // Quick chips
    document.querySelectorAll(".quick-chip").forEach(chip => {
        chip.addEventListener("click", () => {
            inputTarget.value = chip.dataset.target;
            triggerScan();
        });
    });

    btnScan.addEventListener("click", () => triggerScan());
    inputTarget.addEventListener("keydown", (e) => {
        if (e.key === "Enter") triggerScan();
    });

    document.getElementById("btnCopyJson").addEventListener("click", () => {
        const jsonContent = document.getElementById("jsonRaw").textContent;
        navigator.clipboard.writeText(jsonContent).then(() => {
            const btn = document.getElementById("btnCopyJson");
            const old = btn.textContent;
            btn.textContent = "Copied!";
            setTimeout(() => { btn.textContent = old; }, 2000);
        });
    });

    async function triggerScan() {
        let rawTarget = inputTarget.value.trim();
        if (!rawTarget) return;

        // Clean domain (strip protocol, paths, etc)
        let target = rawTarget.replace(/^https?:\/\//i, "").split("/")[0].split("?")[0].trim();
        if (!target) return;
        inputTarget.value = target;

        // Reset UI
        resultsCard.style.display = "none";
        errorCard.style.display = "none";
        loadingCard.style.display = "block";
        btnScan.disabled = true;

        loadingText.textContent = `Initiating scan for ${target}...`;
        loadingSubtext.textContent = "Submitting request to /api/v1/scan";

        const rescan = chkRescan.checked;

        try {
            const scanResp = await fetch(`/api/v1/scan?target=${encodeURIComponent(target)}&rescan=${rescan}`, {
                method: "POST"
            });

            if (!scanResp.ok) {
                const errBody = await scanResp.text();
                throw new Error(`API Error (${scanResp.status}): ${errBody || scanResp.statusText}`);
            }

            const scanData = await scanResp.json();
            const scanId = scanData.scan_id;
            loadingText.textContent = `Scanning ${target} (ID: ${scanId})...`;
            loadingSubtext.textContent = "Analyzing TLS parameters, certificates, ciphers, and trust...";

            pollResults(scanId, target);
        } catch (err) {
            showError(err.message);
        }
    }

    async function pollResults(scanId, target) {
        let attempts = 0;
        const maxAttempts = 60; // 60 seconds timeout

        const interval = setInterval(async () => {
            attempts++;
            try {
                const res = await fetch(`/api/v1/results?id=${scanId}`);
                if (!res.ok) {
                    throw new Error(`Failed to fetch results: HTTP ${res.status}`);
                }

                const data = await res.json();

                if (data.scan_error) {
                    clearInterval(interval);
                    showError(`Scan error: ${data.scan_error}`);
                    return;
                }

                if (data.completion_perc >= 100) {
                    clearInterval(interval);
                    loadingCard.style.display = "none";
                    btnScan.disabled = false;
                    renderResults(data);
                    return;
                }

                loadingSubtext.textContent = `Scan in progress... (${data.completion_perc || 0}%)`;

                if (attempts >= maxAttempts) {
                    clearInterval(interval);
                    showError("Scan timed out after 60 seconds.");
                }
            } catch (err) {
                clearInterval(interval);
                showError(err.message);
            }
        }, 1200);
    }

    function showError(msg) {
        loadingCard.style.display = "none";
        btnScan.disabled = false;
        errorCard.style.display = "block";
        errorText.textContent = msg;
    }

    async function renderResults(data) {
        resultsCard.style.display = "block";

        // Raw JSON
        document.getElementById("jsonRaw").textContent = JSON.stringify(data, null, 2);

        // Analysis items
        const analysisList = data.analysis || [];
        const findAnalyzer = (name) => analysisList.find(a => a.analyzer === name);

        const grading = findAnalyzer("mozillaGradingWorker");
        const evaluation = findAnalyzer("mozillaEvaluationWorker");
        const top1m = findAnalyzer("top1m");
        const certlint = findAnalyzer("awsCertlint");
        const ssllabs = findAnalyzer("sslLabsClientSupport");

        // Grade Badge
        let letter = "N/A";
        let score = "0";
        if (grading && grading.result) {
            letter = grading.result.lettergrade || "N/A";
            score = (grading.result.grade !== undefined) ? `${grading.result.grade}/100` : "";
        }

        const gradeBadge = document.getElementById("resGradeBadge");
        gradeBadge.textContent = letter;
        gradeBadge.className = `grade-badge grade-${letter.charAt(0).toUpperCase()}`;

        document.getElementById("resTarget").textContent = data.target || "";
        document.getElementById("resScore").textContent = score ? `Score: ${score}` : "";
        document.getElementById("resTimestamp").textContent = data.timestamp ? new Date(data.timestamp).toLocaleString() : "";

        // Status badges
        const tagsContainer = document.getElementById("resTags");
        tagsContainer.innerHTML = "";

        if (data.has_tls) {
            tagsContainer.innerHTML += `<span class="badge badge-success">TLS Supported</span>`;
        } else {
            tagsContainer.innerHTML += `<span class="badge badge-danger">No TLS</span>`;
        }

        if (evaluation && evaluation.result && evaluation.result.level) {
            const lvl = evaluation.result.level;
            const lvlClass = (lvl === "modern" || lvl === "intermediate") ? "badge-info" : "badge-warning";
            tagsContainer.innerHTML += `<span class="badge ${lvlClass}">Level: ${lvl}</span>`;
        }

        if (top1m && top1m.result && top1m.result.target) {
            const rank = top1m.result.target.rank;
            if (rank && rank < 1000000) {
                tagsContainer.innerHTML += `<span class="badge badge-info">Top 1M Rank: #${rank.toLocaleString()}</span>`;
            }
        }

        // Connection details
        const conn = data.connection_info || {};
        document.getElementById("resScanIP").textContent = conn.scanIP || "N/A";
        document.getElementById("resServerSide").textContent = conn.serverside ? "Enabled (Server order preferred)" : "Disabled";
        document.getElementById("resCurvesFallback").textContent = conn.curvesFallback ? "Supported" : "Not supported";

        // Fetch & render Certificate info
        if (data.cert_id) {
            fetchCertificate(data.cert_id);
            fetchTrust(data.cert_id);
        } else {
            document.getElementById("certDetails").innerHTML = "<p>No certificate found.</p>";
        }

        // Ciphersuite Table
        const ciphers = conn.ciphersuite || [];
        const cipherBody = document.getElementById("cipherBody");
        cipherBody.innerHTML = "";
        if (ciphers.length === 0) {
            cipherBody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:var(--text-muted);">No cipher suites returned</td></tr>`;
        } else {
            ciphers.forEach((c, idx) => {
                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td><strong>${c.prio !== undefined ? c.prio : idx + 1}</strong></td>
                    <td style="font-family:monospace; color:var(--accent); font-weight:600;">${c.cipher || "Unknown"}</td>
                    <td><span class="badge badge-info">${(c.protocols || []).join(", ") || "TLS"}</span></td>
                    <td>${c.pfs || "None"}</td>
                    <td style="font-size:0.82rem; color:var(--text-secondary);">${(c.curves || []).join(", ") || "-"}</td>
                `;
                cipherBody.appendChild(tr);
            });
        }

        // Analyzers & Recommendations
        const recList = document.getElementById("recList");
        recList.innerHTML = "";
        let recFound = false;

        if (evaluation && evaluation.result && evaluation.result.failures) {
            const fails = evaluation.result.failures;
            ["modern", "intermediate", "old"].forEach(level => {
                if (fails[level] && fails[level].length > 0) {
                    fails[level].forEach(msg => {
                        recFound = true;
                        const li = document.createElement("li");
                        li.className = "rec-item";
                        li.innerHTML = `<strong>[Target: ${level.toUpperCase()}]</strong> ${msg}`;
                        recList.appendChild(li);
                    });
                }
            });
        }

        if (certlint && certlint.result && certlint.result.messages && certlint.result.messages.length > 0) {
            certlint.result.messages.forEach(msg => {
                recFound = true;
                const li = document.createElement("li");
                li.className = "rec-item warn";
                li.innerHTML = `<strong>[AWS CertLint]</strong> ${msg}`;
                recList.appendChild(li);
            });
        }

        if (!recFound) {
            recList.innerHTML = `<li class="rec-item" style="border-left-color:var(--grade-a); color:var(--text-primary);">✓ No issues found. The server configuration conforms with guidelines!</li>`;
        }

        // Client Compatibility
        const clientBody = document.getElementById("clientSupportBody");
        clientBody.innerHTML = "";
        if (ssllabs && ssllabs.result && Array.isArray(ssllabs.result)) {
            // Group oldest supported
            const clients = ssllabs.result.filter(c => c.is_supported);
            const oldestMap = {};
            clients.forEach(c => {
                if (!oldestMap[c.name]) {
                    oldestMap[c.name] = c;
                }
            });

            Object.values(oldestMap).forEach(c => {
                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td><strong>${c.name}</strong> ${c.platform ? `(${c.platform})` : ""}</td>
                    <td>${c.version}</td>
                    <td><span class="badge badge-info">${c.protocol || "-"}</span></td>
                    <td style="font-family:monospace; font-size:0.8rem;">${c.ciphersuite || "-"}</td>
                `;
                clientBody.appendChild(tr);
            });
        } else {
            clientBody.innerHTML = `<tr><td colspan="4" style="text-align:center; color:var(--text-muted);">No client compatibility data available</td></tr>`;
        }
    }

    async function fetchCertificate(certId) {
        try {
            const resp = await fetch(`/api/v1/certificate?id=${certId}`);
            if (!resp.ok) return;
            const cert = await resp.json();

            document.getElementById("certCN").textContent = (cert.subject && cert.subject.cn) || "N/A";
            document.getElementById("certOrg").textContent = (cert.subject && (cert.subject.o || []).join(", ")) || "N/A";
            document.getElementById("certIssuer").textContent = (cert.issuer && cert.issuer.cn) || "N/A";
            
            if (cert.validity) {
                const notBefore = cert.validity.notBefore ? new Date(cert.validity.notBefore).toLocaleDateString() : "";
                const notAfter = cert.validity.notAfter ? new Date(cert.validity.notAfter).toLocaleDateString() : "";
                document.getElementById("certValidity").textContent = `${notBefore} — ${notAfter}`;
            }

            document.getElementById("certSigAlg").textContent = cert.signatureAlgorithm || "N/A";

            if (cert.key) {
                document.getElementById("certKey").textContent = `${cert.key.alg || ""} ${cert.key.size || ""}-bit ${cert.key.curve || ""}`.trim();
            }

            if (cert.hashes) {
                document.getElementById("certSha256").textContent = cert.hashes.sha256 || "N/A";
            }

            if (cert.x509v3Extensions && cert.x509v3Extensions.subjectAlternativeName) {
                document.getElementById("certSAN").textContent = cert.x509v3Extensions.subjectAlternativeName.join(", ") || "None";
            }
        } catch (e) {
            console.error("Failed to load certificate details", e);
        }
    }

    async function fetchTrust(certId) {
        try {
            const resp = await fetch(`/api/v1/paths?id=${certId}`);
            if (!resp.ok) return;
            const paths = await resp.json();
            
            // Check root trust
            let mozilla = false, microsoft = false, apple = false, android = false, ubuntu = false;
            
            function checkValidation(val) {
                if (!val) return;
                if (val.Mozilla && val.Mozilla.isValid) mozilla = true;
                if (val.Microsoft && val.Microsoft.isValid) microsoft = true;
                if (val.Apple && val.Apple.isValid) apple = true;
                if (val.Android && val.Android.isValid) android = true;
                if (val.Ubuntu && val.Ubuntu.isValid) ubuntu = true;
            }

            if (Array.isArray(paths)) {
                paths.forEach(p => {
                    if (p.certificate && p.certificate.validationInfo) {
                        checkValidation(p.certificate.validationInfo);
                    }
                    if (Array.isArray(p.parents)) {
                        p.parents.forEach(par => {
                            if (par.certificate && par.certificate.validationInfo) {
                                checkValidation(par.certificate.validationInfo);
                            }
                        });
                    }
                });
            }

            updateTrustBadge("trustMozilla", mozilla);
            updateTrustBadge("trustMicrosoft", microsoft);
            updateTrustBadge("trustApple", apple);
            updateTrustBadge("trustAndroid", android);
            updateTrustBadge("trustUbuntu", ubuntu);
        } catch (e) {
            console.error("Failed to load trust paths", e);
        }
    }

    function updateTrustBadge(id, isTrusted) {
        const el = document.getElementById(id);
        if (!el) return;
        if (isTrusted) {
            el.querySelector(".trust-icon").textContent = "✓";
            el.querySelector(".trust-icon").style.color = "var(--grade-a)";
            el.style.borderColor = "rgba(16, 185, 129, 0.4)";
        } else {
            el.querySelector(".trust-icon").textContent = "✗";
            el.querySelector(".trust-icon").style.color = "var(--grade-f)";
            el.style.borderColor = "rgba(239, 68, 68, 0.3)";
        }
    }
});

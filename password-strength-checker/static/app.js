const COLOR_MAP = {
    "critical": "#ef4444",
    "weak": "#f97316",
    "fair": "#eab308",
    "strong": "#22c55e",
    "very-strong": "#10b981",
};

let genMode = "password";

document.addEventListener("DOMContentLoaded", () => {
    const pwInput = document.getElementById("password-input");
    if (!pwInput) return;

    const toggleBtn = document.getElementById("toggle-visibility");
    const analyzeSaveBtn = document.getElementById("analyze-save-btn");
    const lengthRange = document.getElementById("gen-length");
    const lengthLabel = document.getElementById("gen-length-val");
    const wordRange = document.getElementById("gen-words");
    const wordLabel = document.getElementById("gen-words-val");
    const generateBtn = document.getElementById("generate-btn");
    const copyBtn = document.getElementById("copy-generated-btn");
    const testGeneratedBtn = document.getElementById("test-generated-btn");

    pwInput.addEventListener("input", () => runAnalyze(false));

    toggleBtn?.addEventListener("click", () => {
        const isHidden = pwInput.type === "password";
        pwInput.type = isHidden ? "text" : "password";
        toggleBtn.textContent = isHidden ? "Hide" : "Show";
    });

    analyzeSaveBtn?.addEventListener("click", () => runAnalyze(true));

    document.querySelectorAll(".sample-chip").forEach((chip) => {
        chip.addEventListener("click", () => {
            pwInput.value = chip.dataset.sample || "";
            pwInput.type = "text";
            if (toggleBtn) toggleBtn.textContent = "Hide";
            runAnalyze(true);
        });
    });

    lengthRange?.addEventListener("input", () => {
        if (lengthLabel) lengthLabel.textContent = lengthRange.value;
    });

    wordRange?.addEventListener("input", () => {
        if (wordLabel) wordLabel.textContent = wordRange.value;
    });

    document.querySelectorAll(".gen-tab").forEach((btn) => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".gen-tab").forEach((b) => b.classList.remove("active"));
            btn.classList.add("active");
            genMode = btn.dataset.mode || "password";
            document.getElementById("password-options").style.display = genMode === "password" ? "block" : "none";
            document.getElementById("passphrase-options").style.display = genMode === "passphrase" ? "block" : "none";
            runGenerate();
        });
    });

    generateBtn?.addEventListener("click", runGenerate);

    copyBtn?.addEventListener("click", async () => {
        const text = document.getElementById("generated-output")?.textContent || "";
        if (!text) return;
        try {
            await navigator.clipboard.writeText(text);
            copyBtn.textContent = "Copied!";
            setTimeout(() => { copyBtn.textContent = "Copy"; }, 1500);
        } catch {
            copyBtn.textContent = "Select & Ctrl+C";
        }
    });

    testGeneratedBtn?.addEventListener("click", () => {
        const text = document.getElementById("generated-output")?.textContent || "";
        if (!text) return;
        pwInput.value = text;
        pwInput.type = "text";
        if (toggleBtn) toggleBtn.textContent = "Hide";
        runAnalyze(true);
    });

    runGenerate();

    const params = new URLSearchParams(window.location.search);
    const demoPw = params.get("demo");
    if (demoPw) {
        pwInput.value = demoPw;
        pwInput.type = "text";
        if (toggleBtn) toggleBtn.textContent = "Hide";
        runAnalyze(false);
    }
});

async function runAnalyze(saveAudit) {
    const pwInput = document.getElementById("password-input");
    const statusMsg = document.getElementById("audit-status");
    if (!pwInput) return;

    const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            password: pwInput.value,
            save_audit: saveAudit,
        }),
    });
    const data = await resp.json();
    renderAnalysis(data);

    if (saveAudit && data.audit_id && statusMsg) {
        statusMsg.textContent = `Audit #${data.audit_id} logged to SQLite backend (metrics only, no plaintext saved).`;
        statusMsg.style.display = "block";
    } else if (statusMsg && !saveAudit) {
        statusMsg.style.display = "none";
    }
}

function renderAnalysis(data) {
    const fill = document.getElementById("meter-fill");
    const badge = document.getElementById("rating-badge");
    const scoreText = document.getElementById("score-text");

    fill.style.width = `${data.score}%`;
    fill.style.backgroundColor = COLOR_MAP[data.rating_color] || "#38bdf8";

    badge.textContent = data.rating;
    badge.className = `badge badge-${data.rating_color}`;
    scoreText.textContent = `${data.score} / 100`;

    document.getElementById("entropy-val").textContent = `${data.effective_entropy_bits} bits`;
    document.getElementById("length-val").textContent = `${data.length} chars`;
    document.getElementById("pool-val").textContent = `${data.pool_size} symbols`;

    document.getElementById("crack-online").textContent = data.crack_times.online_throttled;
    document.getElementById("crack-bcrypt").textContent = data.crack_times.offline_bcrypt;
    document.getElementById("crack-gpu").textContent = data.crack_times.offline_gpu_fast;

    const checklistEl = document.getElementById("checklist-grid");
    checklistEl.innerHTML = "";
    data.checklist.forEach((item) => {
        const div = document.createElement("div");
        div.className = `check-item ${item.passed ? "passed" : "failed"}`;
        div.innerHTML = `<span>${item.passed ? "&#10004;" : "&#10006;"}</span><span>${escapeHtml(item.label)}</span>`;
        checklistEl.appendChild(div);
    });

    const issuesEl = document.getElementById("issues-list");
    issuesEl.innerHTML = "";
    data.issues.forEach((issue) => {
        const li = document.createElement("li");
        li.textContent = issue;
        issuesEl.appendChild(li);
    });

    const recsEl = document.getElementById("recommendations-list");
    recsEl.innerHTML = "";
    data.recommendations.forEach((rec) => {
        const li = document.createElement("li");
        li.textContent = rec;
        recsEl.appendChild(li);
    });
}

async function runGenerate() {
    const payload = genMode === "passphrase"
        ? {
            mode: "passphrase",
            word_count: parseInt(document.getElementById("gen-words").value, 10),
            separator: document.getElementById("gen-sep").value,
        }
        : {
            mode: "password",
            length: parseInt(document.getElementById("gen-length").value, 10),
            use_upper: document.getElementById("opt-upper").checked,
            use_lower: document.getElementById("opt-lower").checked,
            use_digits: document.getElementById("opt-digits").checked,
            use_symbols: document.getElementById("opt-symbols").checked,
            exclude_ambiguous: document.getElementById("opt-ambiguous").checked,
        };

    const resp = await fetch("/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
    });
    const data = await resp.json();

    document.getElementById("generated-output").textContent = data.generated;
    document.getElementById("generated-meta").textContent =
        `Score: ${data.analysis.score}/100 (${data.analysis.rating}) | Effective Entropy: ${data.analysis.effective_entropy_bits} bits`;
}

function escapeHtml(str) {
    return str
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
}

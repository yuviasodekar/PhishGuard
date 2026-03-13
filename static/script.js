let currentType = 'url';

const themeBtn = document.getElementById('theme-toggle');
themeBtn.onclick = () => {
    const body = document.body;
    body.classList.toggle('light');
    const isLight = body.classList.contains('light');
    document.getElementById('theme-icon').setAttribute('data-lucide', isLight ? 'moon' : 'sun');
    lucide.createIcons();
};

function setType(type, element) {
    currentType = type;
    document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));
    element.classList.add('active');
}

document.getElementById('analyze-btn').onclick = async () => {
    const content = document.getElementById('main-input').value;
    if(!content) return;

    const btn = document.getElementById('analyze-btn');
    btn.innerText = "SCANNING...";

    const res = await fetch('/analyze', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ type: currentType, content })
    });
    const data = await res.json();
    
    btn.innerText = "ANALYZE";
    showResults(data);
};

function showResults(data) {
    document.getElementById('results-area').classList.remove('hidden');
    document.getElementById('prob-val').innerText = data.probability + "%";
    document.getElementById('prob-ring').style.strokeDasharray = `${data.probability}, 100`;
    document.getElementById('trust-val').innerText = data.trustScore;
    document.getElementById('trust-ring').style.strokeDasharray = `${data.trustScore}, 100`;
    document.getElementById('cat-val').innerText = data.scamType;
    /* ---------- THREAT BAR VALUES ---------- */

let urgency = 0;
let financial = 0;
let credential = 0;
let language = 0;
let url = 0;
let manipulation = 0;

data.signals.forEach(sig => {

    if(sig.title.includes("Psychological"))
        urgency = 60;

    if(sig.title.includes("Protocol") || sig.title.includes("IP"))
        url = 50;

    if(sig.title.includes("OTP"))
        credential = 70;

});

/* small randomness so chart looks dynamic */
financial = data.scamType.includes("Bank") ? 70 : 0;
manipulation = data.probability > 40 ? 40 : 0;
language = data.probability > 20 ? 30 : 0;

updateBar("urgency", urgency);
updateBar("financial", financial);
updateBar("credential", credential);
updateBar("language", language);
updateBar("url", url);
updateBar("manipulation", manipulation);

    document.getElementById('signals-box').innerHTML = data.signals.map(s => `
        <div style="border-left: 2px solid var(--danger); padding: 10px; margin-bottom: 10px; background: rgba(255,0,0,0.05);">
            <small style="color:var(--danger); font-weight:bold;">${s.title}</small>
            <p style="margin:5px 0; font-size:0.8rem; color:var(--text);">${s.desc}</p>
        </div>
    `).join('');

    document.getElementById('explanation-text').innerText = data.explanation;
    document.getElementById('tips-list').innerHTML = data.tips.map(t => `<li>${t}</li>`).join('');

    updateHistory(data);
    document.getElementById('results-area').scrollIntoView({ behavior: 'smooth' });
}

function updateHistory(data) {
    let logs = JSON.parse(localStorage.getItem('cyber_logs') || "[]");
    logs.unshift({...data, date: new Date().toLocaleTimeString()});
    localStorage.setItem('cyber_logs', JSON.stringify(logs.slice(0, 5)));
    renderLogs();
}

function renderLogs() {
    let logs = JSON.parse(localStorage.getItem('cyber_logs') || "[]");
    document.getElementById('history-log').innerHTML = logs.map(l => `
        <div class="history-item">
            <span>[${l.date}] ${l.scamType}</span>
            <span style="color:var(--danger)">RISK: ${l.probability}%</span>
        </div>
    `).join('');
}

function clearHistory() {
    if(confirm("Wipe all system logs?")) {
        localStorage.removeItem('cyber_logs');
        renderLogs();
    }
}

renderLogs();
lucide.createIcons();
function updateBar(name, value){

    const bar = document.getElementById("bar-"+name);
    const val = document.getElementById("val-"+name);

    if(bar){
        bar.style.width = value + "%";
    }

    if(val){
        val.innerText = value + "%";
    }
}

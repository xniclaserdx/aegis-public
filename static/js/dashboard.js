"use strict";

const byId = id => document.getElementById(id);
const recent = [];
const sampleLimit = 30;
const isNormal = row => row.predicted_label === "normal.";
const displayLabel = value => String(value).replace(/\.$/, "");
const formatCount = value => value.toLocaleString("en-US");
const run = byId("run");
const reset = byId("reset");
const filter = byId("filter");
let running = false;
let flaggedOnly = false;

function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    const unit = Math.min(3, Math.floor(Math.log2(bytes) / 10));
    return +(bytes / 1024 ** unit).toFixed(1) + " " + ["B", "KiB", "MiB", "GiB"][unit];
}

function updateTotals(normal, flagged) {
    byId("normal").textContent = formatCount(normal);
    byId("flagged").textContent = formatCount(flagged);
    byId("rate").textContent = flagged ? (100 * flagged / (normal + flagged)).toFixed(2) + "%" : "0%";
}

function drawVolume() {
    const plot = byId("plot");
    byId("window").textContent = recent.length + (recent.length === 1 ? " sample" : " samples");
    if (!recent.length) {
        plot.textContent = "Start a simulation to see traffic.";
        return;
    }
    const width = plot.clientWidth;
    const height = plot.clientHeight;
    const chart = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    chart.setAttribute("role", "img");
    chart.setAttribute("aria-label", "Source and destination bytes for the latest connections");
    plot.replaceChildren(chart);
    function draw(tag, attrs, text) {
        const node = document.createElementNS(chart.namespaceURI, tag);
        for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
        if (text !== undefined) node.textContent = text;
        chart.append(node);
        return node;
    }

    const peak = Math.max(1, ...recent.flatMap(row => [row.src_bytes, row.dst_bytes]));
    const scale = 2 ** Math.ceil(Math.log2(peak / 4));
    const max = Math.max(4, Math.ceil(peak / scale) * scale);
    const x = i => 62 + i * (width - 92) / Math.max(1, recent.length - 1);
    const y = bytes => 8 + (height - 38) * (1 - bytes / max);
    for (let tick = 0; tick <= 4; tick++) {
        const bytes = max * tick / 4;
        draw("line", { x1: 62, x2: width - 12, y1: y(bytes), y2: y(bytes), stroke: "var(--line)" });
        draw("text", { x: 54, y: y(bytes) + 4, "text-anchor": "end", fill: "currentColor" }, formatBytes(bytes));
    }
    const ticks = Math.min(recent.length, Math.max(2, Math.floor((width - 60) / 76)));
    for (let i = 0; i < ticks; i++) {
        const index = Math.round(i * (recent.length - 1) / Math.max(1, ticks - 1));
        draw("text", { x: x(index), y: height - 4, "text-anchor": "middle", fill: "currentColor" }, recent[index].timestamp);
    }
    for (const [key, color] of [["src_bytes", "var(--blue)"], ["dst_bytes", "var(--teal)"]]) {
        const points = recent.map((row, i) => x(i) + "," + y(row[key]));
        draw("polygon", {
            points: [x(0) + "," + y(0), ...points, x(points.length - 1) + "," + y(0)].join(" "),
            fill: color, opacity: 0.07,
        });
        draw("polyline", { points: points.join(" "), stroke: color, "stroke-width": 2.3, "stroke-linejoin": "round", fill: "none" });
        recent.forEach((row, i) => {
            const dot = draw("circle", { cx: x(i), cy: y(row[key]), r: i === recent.length - 1 ? 4 : 2, fill: color });
            const title = document.createElementNS(chart.namespaceURI, "title");
            title.textContent = row.timestamp + " · " + formatCount(row[key]) + " B";
            dot.append(title);
        });
    }
}

function drawLabels() {
    const counts = new Map();
    for (const row of recent) {
        const name = displayLabel(row.predicted_label);
        counts.set(name, (counts.get(name) || 0) + 1);
    }
    const items = [...counts].sort((a, b) => b[1] - a[1]);
    if (items.length > 4) {
        const remaining = items.splice(3);
        items.push(["Other", remaining.reduce((sum, item) => sum + item[1], 0)]);
    }
    const labels = byId("labels");
    labels.replaceChildren();
    byId("total").textContent = recent.length;
    const colors = ["red", "gold", "purple", "blue"];
    let offset = 0;
    const slices = items.map(([name, count]) => {
        const color = "var(--" + (name === "normal" ? "teal" : colors.shift()) + ")";
        const line = document.createElement("div");
        line.className = "row";
        const key = document.createElement("span");
        key.className = "key";
        key.style.setProperty("--series", color);
        key.textContent = name;
        const value = document.createElement("b");
        value.textContent = count;
        line.append(key, value);
        labels.append(line);
        const start = offset;
        offset += 100 * count / recent.length;
        return color + " " + start + "% " + offset + "%";
    });
    document.querySelector(".ring").style.setProperty("--slices", slices.length ? "conic-gradient(" + slices.join(",") + ")" : "");
}

function drawRows() {
    const body = byId("rows");
    body.replaceChildren();
    const visible = recent.filter(row => !flaggedOnly || !isNormal(row)).slice(-5).reverse();
    if (!visible.length) {
        const cell = body.insertRow().insertCell();
        cell.colSpan = 7;
        cell.textContent = flaggedOnly ? "No flagged connections in this window." : "Waiting for connections.";
    }
    for (const item of visible) {
        const row = body.insertRow();
        for (const value of [
            item.timestamp, item.protocol_type.toUpperCase(), item.service,
            formatBytes(item.src_bytes), formatBytes(item.dst_bytes),
            displayLabel(item.predicted_label), displayLabel(item.real_label),
        ]) {
            row.insertCell().textContent = value;
        }
        if (!isNormal(item)) row.cells[5].className = "flagged";
    }
}

function renderRecent() {
    drawVolume();
    drawLabels();
    drawRows();
}

function setStatus(text, enabled, message = "") {
    byId("loading").hidden = text !== "Preparing";
    if (byId("signin")) byId("signin").hidden = enabled;
    byId("state").textContent = text;
    byId("state").classList.toggle("running", running);
    run.textContent = running ? "Stop" : "Start";
    run.classList.toggle("running", running);
    run.disabled = reset.disabled = !enabled;
    byId("error").textContent = message;
    byId("error").hidden = !message;
}

function clearTraffic() {
    recent.length = 0;
    updateTotals(0, 0);
    renderRecent();
}

function connectionLost(expired) {
    // A reset may happen in another tab while this one is disconnected.
    running = false;
    clearTraffic();
    setStatus(expired ? "Signed out" : "Disconnected", false,
        expired ? "Your session ended." : "Waiting for a connection.");
}

function bindSimulation(socket) {
    socket.on("simulation_status", data => {
        if (data.status === "expired") {
            connectionLost(true);
            return;
        }
        running = data.status === "started" || data.status === "starting";
        if (data.status === "starting") {
            setStatus("Preparing", true);
            return;
        }
        if (data.status === "reset") {
            clearTraffic();
        } else if (data.normal_count != null && data.bad_count != null) {
            updateTotals(data.normal_count, data.bad_count);
        }
        setStatus(running ? "Running" : "Stopped", true, data.message);
    });
    socket.on("update_data", data => {
        recent.push(data);
        if (recent.length > sampleLimit) recent.shift();
        updateTotals(data.normal_count, data.bad_count);
        renderRecent();
    });
    socket.on("disconnect", reason => connectionLost(reason === "io server disconnect"));
    socket.on("connect_error", () => setStatus("Offline", false, "Unable to connect. Check your connection and sign-in."));
    run.addEventListener("click", () => {
        setStatus(running ? "Stopping…" : "Starting…", false);
        socket.emit(running ? "stop_simulation" : "start_simulation");
    });
    reset.addEventListener("click", () => {
        setStatus("Resetting…", false);
        socket.emit("reset_data");
    });
}

filter.addEventListener("click", () => {
    flaggedOnly = !flaggedOnly;
    filter.setAttribute("aria-pressed", String(flaggedOnly));
    drawRows();
});
new ResizeObserver(drawVolume).observe(byId("plot"));
renderRecent();
if (window.io) {
    bindSimulation(window.io());
} else {
    setStatus("Offline", false, "The Socket.IO client failed to load. Reload to try again.");
}
if (byId("account")) {
    fetch("/user_info")
        .then(response => response.json())
        .then(user => {
            byId("account").textContent = user.email + " · " + user.role;
            byId("admin").hidden = user.role !== "admin";
        })
        .catch(() => { byId("account").textContent = "Account unavailable"; });
}

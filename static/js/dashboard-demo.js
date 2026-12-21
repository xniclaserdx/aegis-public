"use strict";

// Only included in the offline export. Match the dashboard's Socket.IO events.
window.io = function demoSocket() {
    const listeners = new Map();
    const services = ["http", "domain_u", "smtp", "http", "ftp_data", "https"];
    const flags = ["neptune.", "portsweep.", "neptune.", "satan."];
    let timer;
    let count = 0;
    let flagged = 0;

    function tick() {
        const service = services[count % services.length];
        const attack = count % 10 === 8;
        const label = attack ? flags[flagged++ % flags.length] : "normal.";
        const wave = Math.sin(count * 0.6) + Math.cos(count * 1.4);
        const timestamp = new Date(Date.UTC(2026, 0, 1, 14, 32, count)).toISOString().slice(11, 19);
        count++;
        listeners.get("update_data")({
            timestamp,
            protocol_type: service === "domain_u" ? "udp" : "tcp",
            service,
            src_bytes: Math.round(3000 + 1010 * wave + (attack ? 2900 : 0)),
            dst_bytes: Math.round(1700 + 690 * Math.cos(count * 0.85) + 360 * wave),
            predicted_label: label,
            real_label: label,
            normal_count: count - flagged,
            bad_count: flagged,
        });
    }

    function emit(command) {
        clearInterval(timer);
        let status = "stopped";
        if (command === "start_simulation") {
            timer = setInterval(tick, 1000);
            status = "started";
        } else if (command === "reset_data") {
            count = flagged = 0;
            status = "reset";
        }
        listeners.get("simulation_status")({ status });
    }

    queueMicrotask(() => {
        for (let i = 0; i < 30; i++) tick();
        emit("start_simulation");
    });
    return { on: (event, handler) => listeners.set(event, handler), emit };
};

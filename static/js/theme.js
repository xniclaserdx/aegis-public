"use strict";

(() => {
    const root = document.documentElement;
    const key = "aegis-theme";
    try {
        const saved = localStorage.getItem(key);
        if (saved === "dark" || saved === "light") root.style.colorScheme = saved;
    } catch {
        // Some offline viewers disable storage.
    }
    document.getElementById("theme").addEventListener("click", () => {
        const current = root.style.colorScheme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
        root.style.colorScheme = current === "dark" ? "light" : "dark";
        try {
            localStorage.setItem(key, root.style.colorScheme);
        } catch {
            // The chosen theme still applies for this page.
        }
    });
})();

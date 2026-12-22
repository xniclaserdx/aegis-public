const table = document.getElementById("data-table");
const body = table.tBodies[0];
const search = document.getElementById("search");
const clearFilters = document.getElementById("clear");
const pageSize = document.getElementById("page-size");
const previous = document.getElementById("previous");
const next = document.getElementById("next");
const resultCount = document.getElementById("result-count");

// Keep the original cells intact when sorting, filtering or changing pages.
const rows = Array.from(body.rows, element => {
    const values = Array.from(element.cells, cell => cell.textContent);
    return {element, values, text: values.join(" ").toLowerCase()};
});
const headings = Array.from(table.tHead.rows[0].cells);
const filters = headings.map(cell => cell.querySelector("select"));
const collator = new Intl.Collator("en", {numeric: true, sensitivity: "base"});
let page = 0;
let sortIndex = -1;
let direction = 1;

const comparisons = headings.map((heading, index) => {
    const values = [...new Set(rows.map(row => row.values[index]))];
    const numeric = values.every(value => value.trim() && Number.isFinite(Number(value)));
    const compare = numeric ? (a, b) => Number(a) - Number(b) : collator.compare;
    for (const value of values.sort(compare)) {
        filters[index].add(new Option(value || "(empty)", value));
    }
    filters[index].addEventListener("change", firstPage);
    heading.querySelector("button").addEventListener("click", () => {
        direction = sortIndex === index ? -direction : 1;
        if (sortIndex !== -1) headings[sortIndex].removeAttribute("aria-sort");
        sortIndex = index;
        heading.setAttribute("aria-sort", direction === 1 ? "ascending" : "descending");
        firstPage();
    });
    return compare;
});

function renderPage() {
    const words = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const matches = rows.filter(row =>
        words.every(word => row.text.includes(word)) &&
        filters.every((filter, index) => !filter.selectedIndex || filter.value === row.values[index])
    );
    if (sortIndex !== -1) {
        const compare = comparisons[sortIndex];
        matches.sort((a, b) => direction * compare(a.values[sortIndex], b.values[sortIndex]));
    }

    const size = Number(pageSize.value);
    const start = page * size;
    const end = Math.min(start + size, matches.length);
    body.replaceChildren(...matches.slice(start, end).map(row => row.element));
    resultCount.textContent = matches.length
        ? (start + 1) + " to " + end + " of " + matches.length
        : "No matching connections";
    previous.disabled = page === 0;
    next.disabled = end >= matches.length;
    clearFilters.disabled = !search.value && filters.every(filter => !filter.selectedIndex);
}

function firstPage() {
    page = 0;
    renderPage();
}

search.addEventListener("input", firstPage);
pageSize.addEventListener("change", firstPage);
clearFilters.addEventListener("click", () => {
    search.value = "";
    for (const filter of filters) filter.selectedIndex = 0;
    firstPage();
});
previous.addEventListener("click", () => {
    page--;
    renderPage();
});
next.addEventListener("click", () => {
    page++;
    renderPage();
});
renderPage();

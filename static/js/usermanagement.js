const accounts = document.getElementById('accounts');
const selected = document.getElementById('selected');
const removeButton = document.getElementById('remove');

function updateSelection() {
    const count = accounts.querySelectorAll('input:checked:enabled').length;
    selected.textContent = count + ' selected';
    accounts.querySelectorAll('button[type="submit"]').forEach(button => {
        button.disabled = count === 0;
    });
}

accounts.addEventListener('change', updateSelection);
window.addEventListener('pageshow', updateSelection);
updateSelection();

accounts.addEventListener('submit', event => {
    if (event.submitter === removeButton) {
        const count = accounts.querySelectorAll('input:checked:enabled').length;
        const target = count === 1 ? 'the selected account' : count + ' selected accounts';
        if (!window.confirm('Permanently remove ' + target + '?')) {
            event.preventDefault();
        }
    }
});

document.getElementById('theme').addEventListener('click', () => {
    const root = document.documentElement;
    const dark = root.style.colorScheme
        ? root.style.colorScheme === 'dark'
        : window.matchMedia('(prefers-color-scheme: dark)').matches;
    root.style.colorScheme = dark ? 'light' : 'dark';
});

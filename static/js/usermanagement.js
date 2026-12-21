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
        if (!window.confirm('Permanently remove ' + count + ' selected account(s)?')) {
            event.preventDefault();
        }
    }
});

const theme = document.getElementById('theme');
function setDarkMode(enabled) {
    document.body.classList.toggle('dark', enabled);
    theme.textContent = enabled ? 'Light mode' : 'Dark mode';
}

setDarkMode(window.matchMedia('(prefers-color-scheme: dark)').matches);
theme.addEventListener('click', () => setDarkMode(!document.body.classList.contains('dark')));

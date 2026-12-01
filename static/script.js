document.addEventListener("DOMContentLoaded", function() {

    let scanButton = document.getElementById("scan-btn");

    if (scanButton) {
        scanButton.addEventListener("click", function() {
            console.log("Scan button clicked! Processing data...");
            // Можна додати alert("Processing..."); якщо хочете бачити спливаюче вікно
        });
    }
});

document.addEventListener('DOMContentLoaded', function() {
    // Шукаємо всі заголовки таблиці
    const headers = document.querySelectorAll('th');

    headers.forEach(header => {
        // Додаємо вказівник миші, щоб було видно, що на них можна клікати
        header.style.cursor = 'pointer';

        header.addEventListener('click', () => {
            const table = header.closest('table');
            const tbody = table.querySelector('tbody') || table;
            // Отримуємо всі рядки, крім першого (заголовка)
            const rows = Array.from(tbody.querySelectorAll('tr')).slice(0);
            const index = Array.from(header.parentNode.children).indexOf(header);

            // Визначаємо напрямок сортування
            const isAscending = header.classList.contains('asc');
            headers.forEach(h => h.classList.remove('asc', 'desc'));
            header.classList.add(isAscending ? 'desc' : 'asc');

            // Логіка сортування (числа або текст)
            rows.sort((a, b) => {
                const aText = a.children[index].innerText;
                const bText = b.children[index].innerText;

                // Перевіряємо, чи це числа
                const aNum = parseFloat(aText);
                const bNum = parseFloat(bText);

                if (!isNaN(aNum) && !isNaN(bNum)) {
                    return isAscending ? bNum - aNum : aNum - bNum;
                }
                // Якщо текст (наприклад, хеші)
                return isAscending ? bText.localeCompare(aText) : aText.localeCompare(bText);
            });

            // Повертаємо відсортовані рядки назад у таблицю
            rows.forEach(row => tbody.appendChild(row));
        });
    });
});












const togglePasswordBtn = document.getElementById('toggle-password');
        const passwordInput = document.getElementById('password');

        togglePasswordBtn.addEventListener('click', function () {
            // Check the current type and swap it
            const type = passwordInput.getAttribute('type') === 'password' ? 'text' : 'password';
            passwordInput.setAttribute('type', type);

            // Swap the icon so the user knows the state
            this.textContent = type === 'password' ? 'o' : 'x';
        });
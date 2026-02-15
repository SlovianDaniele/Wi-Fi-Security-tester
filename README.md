# 🛡️ Network Security Tester

![Version](https://img.shields.io/badge/version-1.5-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-brightgreen.svg)
![Platform](https://img.shields.io/badge/platform-Windows-lightgrey.svg)
![License](https://img.shields.io/badge/license-MIT-orange.svg)

**Network Security Tester** — це потужний інструмент для аудиту безпеки Wi-Fi мереж. Додаток поєднує в собі гнучкість Python (Backend) та сучасний вигляд HTML5/JS (Frontend) завдяки фреймворку PyWebView. Вся важка робота виконується всередині віртуальної машини Kali Linux через автоматизовані SSH-команди.

---

## ✨ Основні можливості

- **🚀 Auto Mode**: Повний цикл тестування однією кнопкою (Сканування -> WPS Pixie Dust -> Deauth -> Handshake Capture -> Brute Force).
- **📡 Wi-Fi Аналітика**: Глибоке сканування мереж за допомогою `wash` та `airodump-ng`.
- **🔐 Робота з Handshake**: Ефективне перехоплення (Deauth атаки) та розшифрування через `hashcat`.
- **🔌 WPS Аудит**: Перевірка вразливостей через `reaver` та `Pixie Dust`.
- **🔍 Мережевий сканер**: Інтеграція з `Nmap` для аналізу відкритих портів та сервісів.
- **📚 CUPP**: Вбудований генератор персоналізованих словників для брутфорсу.
- **🎨 Сучасний UI**: Темна тема, реал-тайм прогрес-бари та система сповіщень.

---

## 🛠️ Технології

- **Desktop Core**: PyWebView (API Bridge без HTTP)
- **Frontend**: Bootstrap 5.3, Jinja2 Templates, ES6 JavaScript
- **Backend**: Python 3.10+, Paramiko (SSH), VirtualBox CLI
- **VM**: Kali Linux (Customized Image)

---

## 📥 Встановлення

### 1. Програма
Скомпілюйте проект або завантажте інсталятор. Для ручного запуску:
```bash
git clone [https://github.com/SlovianDaniele/Network-Secuirt-tester.git](https://github.com/SlovianDaniele/Network-Secuirt-tester.git)
cd Network-Secuirt-tester
pip install -r requirements.txt
python app.py
```
---
2. Віртуальна машина (Обов'язково)

Додаток вимагає наявності образу MAN.ova.

    Завантажити образ: GitHub Releases

⚙️ Налаштування VirtualBox (Важливо!)

Оскільки додаток використовує зовнішні інструменти Kali Linux, необхідно правильно підготувати середовище VirtualBox:

    Встановіть Oracle VirtualBox (версії 7.x).

    Встановіть VirtualBox Extension Pack (потрібно для роботи USB Wi-Fi адаптерів).

    Імпортуйте образ:

        Файл -> Імпортувати конфігурацію -> Оберіть файл MAN.ova.

    Налаштування мережі:

        У налаштуваннях VM перейдіть до розділу Мережа.

        Оберіть Тип підключення: Bridged Adapter (Мережевий міст).

    Налаштування USB:

        У розділі USB додайте фільтр для вашого зовнішнього Wi-Fi адаптера.

        Примітка: Адаптер повинен підтримувати Monitor Mode.

📂 Структура проекту
Plaintext

├── app.py                  # Головний файл (PyWebView window)
├── server.py               # API клас (Python-JS bridge)
├── lib/                    # Логіка та утиліти
│   ├── vm_utils.py         # Керування VirtualBox (VBoxManage)
│   ├── ssh_utils.py        # SSH з'єднання та виконання команд
│   ├── handshake_utils.py  # Робота з хендшейками
│   └── ...                 # Інші модулі (Nmap, WPS, CUPP)
├── templates/              # HTML шаблони Jinja2
├── static/                 # CSS та JavaScript модулі
└── handshake/              # Сховище перехоплених файлів

⚠️ Вирішення проблем (Troubleshooting)
Помилка PermissionError: [WinError 5] Access is denied

Ця помилка виникає, коли Python намагається створити папку у захищених системних директоріях (наприклад, Program Files).

    Рішення 1: Запустіть додаток від імені Адміністратора.

    Рішення 2: Встановіть додаток у папку, де користувач має повні права (наприклад, C:\Users\Ім'я\Documents\NetworkTester).

Не вдається підключитися до VM (SSH Error)

    Переконайтеся, що назва віртуалки у VirtualBox — MAN.

    Перевірте, чи запущена VM та чи доступний IP (зазвичай визначається автоматично).

📜 Ліцензія та Відмова від відповідальності

Цей інструмент створений виключно для освітніх цілей та санкціонованого тестування безпеки. Автор не несе відповідальності за будь-яке незаконне використання даного ПЗ.

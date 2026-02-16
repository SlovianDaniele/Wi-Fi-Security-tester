# 🛡️ Network Security Tester

![Version](https://img.shields.io/badge/version-1.5-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-brightgreen.svg)
![Platform](https://img.shields.io/badge/platform-Windows-lightgrey.svg)
![License](https://img.shields.io/badge/license-MIT-orange.svg)

**Network Security Tester** — це потужний інструмент для аудиту безпеки Wi-Fi мереж. Додаток поєднує гнучкість Python (Backend) та сучасний вигляд HTML5/JS (Frontend) завдяки фреймворку PyWebView. Вся важка робота виконується всередині віртуальної машини Kali Linux через автоматизовані SSH-команди.

---

## ✨ Основні можливості

- 🚀 **Auto Mode** — повний цикл тестування однією кнопкою
  *(Сканування → WPS Pixie Dust → Deauth → Handshake Capture → Brute Force)*
- 📡 **Wi-Fi аналітика** — глибоке сканування через `wash` та `airodump-ng`
- 🔐 **Робота з Handshake** — перехоплення (Deauth) та розшифрування через `hashcat`
- 🔌 **WPS аудит** — перевірка вразливостей через `reaver` і Pixie Dust
- 🔍 **Мережевий сканер** — інтеграція з `nmap`
- 📚 **CUPP** — генератор персоналізованих словників
- 🎨 **Сучасний UI** — темна тема, прогрес-бари в реальному часі, сповіщення

---

## 🛠️ Технології

- **Desktop Core:** PyWebView (API-міст без HTTP)
- **Frontend:** Bootstrap 5.3, Jinja2 Templates, ES6 JavaScript
- **Backend:** Python 3.10+, Paramiko (SSH), VirtualBox CLI
- **VM:** Kali Linux (кастомний образ)

---

## 📥 Встановлення

### 1️⃣ Програма

```bash
git clone https://github.com/SlovianDaniele/Network-Secuirt-tester.git
cd Network-Secuirt-tester
pip install -r requirements.txt
python app.py
```

---

### 2️⃣ Віртуальна машина (обов’язково)

Додаток вимагає образ **MAN.ova**.

- Завантажте образ із **GitHub Releases**

---

## ⚙️ Налаштування VirtualBox

Оскільки додаток використовує інструменти Kali Linux, потрібно правильно підготувати середовище VirtualBox.

### 1. Встановлення

- Встановіть **Oracle VirtualBox 7.x**
- Встановіть **VirtualBox Extension Pack** *(потрібен для USB Wi-Fi адаптерів)*

### 2. Імпорт образу

```
Файл → Імпортувати конфігурацію → оберіть MAN.ova
```

### 3. Мережа

```
Тип підключення: Bridged Adapter
```

### 4. USB

- Додайте **USB-фільтр** для зовнішнього Wi-Fi адаптера
- Адаптер **повинен підтримувати Monitor Mode**

---

## 📂 Структура проєкту

```
├── app.py                  # Головний файл (PyWebView window)
├── server.py               # API клас (Python ↔ JS bridge)
├── lib/
│   ├── vm_utils.py         # Керування VirtualBox (VBoxManage)
│   ├── ssh_utils.py        # SSH-з’єднання та виконання команд
│   ├── handshake_utils.py  # Робота з handshake
│   └── ...                 # Інші модулі (Nmap, WPS, CUPP)
├── templates/              # HTML-шаблони Jinja2
├── static/                 # CSS та JavaScript
└── handshake/              # Сховище перехоплених файлів
```

---

## ⚠️ Troubleshooting

### PermissionError: `[WinError 5] Access is denied`

Причина: Python намагається створити папку у захищених системних директоріях
(наприклад, `Program Files`).

**Рішення:**

1. Запустіть програму **від імені адміністратора**
2. Встановіть додаток у папку з повними правами, наприклад:
   ```
   C:\Users\<Ім'я>\Documents\NetworkTester
   ```

---

### SSH-помилка підключення до VM

Перевірте:

- Назва VM у VirtualBox — **MAN**
- VM **запущена**
- IP-адреса **визначається автоматично**

---

## 📜 Ліцензія та відмова від відповідальності

Цей інструмент створений **виключно для освітніх цілей**
та **санкціонованого тестування безпеки**.

Автор **не несе відповідальності** за будь-яке незаконне використання даного ПЗ.

# 🖧 Network Share Scanner

> **Кроссплатформенный инструмент для поиска и подключения сетевых SMB-ресурсов**

## 📖 About / О проекте

**Network Share Scanner** is a cross-platform CLI utility for discovering and mounting SMB network shares on Linux and macOS systems.

**Network Share Scanner** — это кроссплатформенная CLI-утилита для обнаружения и монтирования SMB-сетевых ресурсов на Linux и macOS.

---

## 👤 Author / Автор

**Svarshik-arch**  
GitHub: [@Svarshik-arch](https://github.com/Svarshik-arch)

---

## ✨ Features / Возможности

| English | Русский |
|---------|---------|
| Automatically scans local network for available SMB shares | Автоматическое сканирование локальной сети для поиска SMB-ресурсов |
| Mounts detected shares with a single command | Монтирование найденных ресурсов одной командой |
| Interactive mode for manual share selection | Интерактивный режим для выбора ресурса из списка |
| Background monitoring for new network shares | Фоновый мониторинг появления новых сетевых ресурсов |
| Supports guest and authenticated connections | Поддержка гостевого доступа и аутентификации |

**Detection methods / Методы обнаружения:**
- **macOS:** `smbutil`
- **Linux:** `smbclient` (local subnet scan /24)

**Mount methods / Методы монтирования:**
- **macOS:** `mount_smbfs`
- **Linux:** `mount -t cifs`

---

## 📋 Requirements / Требования

- Python 3.7+
- **OS:** Linux, macOS
- **Python packages:** `inquirer`, `schedule`
- **Linux:** `smbclient` (`sudo apt install smbclient`)
- **macOS:** `smbutil` (pre-installed / предустановлен)

---

## 🚀 Installation / Установка

```bash
git clone https://github.com/Svarshik-arch/netwok-share-scanner.git
cd network-scanner
pip install -r requirements.txt
```

---

## 🎯 Usage / Использование

### Scan network / Сканирование сети
```bash
python network_drive_scanner.py --scan
```

### Mount a specific share / Подключение конкретного ресурса
```bash
python network_drive_scanner.py --mount SHARE_NAME
```

### Mount with credentials / Подключение с аутентификацией (Linux)
```bash
python network_drive_scanner.py --mount SHARE_NAME --username user --password pass
```

### Interactive mode / Интерактивный режим
```bash
python network_drive_scanner.py
```

---

## 📄 License / Лицензия

MIT License — see [LICENSE](LICENSE) for details.

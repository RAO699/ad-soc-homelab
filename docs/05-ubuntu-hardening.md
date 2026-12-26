# Ubuntu Server Hardening for Wazuh (SIEM)

> [!NOTE] Требования к системе
> Ubuntu 22.04/24.04 LTS или Debian 11/12. Предполагается, что сервер уже создан, на нём есть непривилегированный пользователь с `sudo` и настроен вход по SSH-ключу.

> [!IMPORTANT] Связанные артефакты
> Этот документ — руководство для людей. Готовая автоматизация лежит в `hardening/`:
> * `hardening/harden-wazuh.sh` — применение настроек безопасности;
> * `hardening/verify-hardening.sh` — аудит соответствия.
>
> Порядок работы: сначала `harden-wazuh.sh`, затем `verify-hardening.sh`.

Правила firewall, SSH и параметры ядра в этом проекте ужесточаются по одному стандарту: **UFW — default deny, вход по SSH только по ключу и только с IP администраторов, сетевой стек — антиспуфинг в режиме loose.**

---

## 1. Схема сетевого взаимодействия

```mermaid
flowchart LR
    Admin[Администратор<br/>ADMIN_IP] -->|TCP 22: SSH<br/>TCP 443: Dashboard| UFW{UFW Firewall}
    Agents[Агенты Wazuh<br/>AGENT_SUBNET] -->|TCP 1514: Events<br/>TCP 1515: Enrollment| UFW
    Internet((Внешняя сеть)) -.->|deny incoming| UFW
    UFW --> Wazuh[Сервер Wazuh<br/>SSH + Fail2ban + NTP]
```

---

## 2. Принципы

* **Default deny:** всё входящее закрыто, открывается только то, что реально нужно.
* **Least privilege:** SSH — только по ключу, только с IP администраторов; root-вход запрещён.
* **Idempotent:** скрипт можно запускать повторно — он не ломает уже применённое состояние.
* **Никогда не отрезай себя от сервера:** каждое изменение проверяется во **втором** окне терминала (см. §6).

---

## 3. Имя сервера (hostname)

```bash
sudo hostnamectl set-hostname siem01
echo "127.0.1.1 siem01" | sudo tee -a /etc/hosts
```

Локальная привязка в `/etc/hosts` нужна, чтобы `sudo` и сетевые службы не подвисали на обратном разрешении имени.

---

## 4. Обновления и автопатчинг

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades   # выбрать Yes
```

> [!TIP] Автопатчинг в лаборатории
> `unattended-upgrades` по умолчанию ставит обновления безопасности, но **не** перезагружается. Если сервер не критичен к рестарту — включи `Unattended-Upgrade::Automatic-Reboot "true"` в `/etc/apt/apt.conf.d/50unattended-upgrades`.

---

## 5. Время: UTC + NTP

Для SIEM это не косметика: события приходят с разных источников (Windows-агенты, Linux, сеть), и корреляция корректна только если **все часы идут в одной зоне**.

```bash
sudo timedatectl set-timezone UTC
sudo timedatectl set-ntp true
timedatectl status
```

> [!IMPORTANT] Стандарт проекта — UTC
> Все логи стенда нормализуются по **UTC**. Локальная зона (`Europe/…`) в документации не используется, иначе в дашборде события из разных систем «разъезжаются» во времени. Настраивать локальную зону конкретному администратору — задача клиента, а не сервера.

---

## 6. Харденинг SSH

Отдельный drop-in файл `/etc/ssh/sshd_config.d/00-hardening.conf` — так основной `/etc/ssh/sshd_config` остаётся нетронутым и его не затирают обновления пакета:

```ini
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
MaxAuthTries 3
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 30
MaxStartups 10:30:60
AllowUsers <admin_user>
```

Проверка синтаксиса и **мягкая** перезагрузка:

```bash
sudo sshd -t && sudo systemctl reload ssh
```

> [!WARNING] Проверяй вход во ВТОРОМ окне терминала
> Опечатка в `AllowUsers` или отсутствие публичного ключа в `~/.ssh/authorized_keys` — и удалённый доступ потерян. Спасение останется только через локальную консоль гипервизора. Поэтому: `sshd -t` (проверка синтаксиса) → `reload` (не `restart`!) → **не закрывая текущую сессию**, зайти по SSH новым окном.
>
> `reload` выбран осознанно: если новый конфиг неработоспособен, sshd продолжает работать со старым и ты не остаёшься без доступа.

---

## 7. Защита от брутфорса (Fail2ban)

```bash
sudo apt install -y fail2ban
```

`/etc/fail2ban/jail.local`:

```ini
[sshd]
enabled = true
backend = systemd
mode = aggressive
maxretry = 5
findtime = 10m
bantime = 1h
```

```bash
sudo systemctl enable --now fail2ban
sudo fail2ban-client status sshd
```

---

## 8. Настройка файрвола (UFW)

```bash
sudo apt install -y ufw
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw logging on

# Доступ администраторов
sudo ufw allow from <ADMIN_IP> to any port 22  proto tcp comment "SSH Admin"
sudo ufw allow from <ADMIN_IP> to any port 443 proto tcp comment "Wazuh Dashboard"

# Доступ агентов Wazuh
sudo ufw allow from <AGENT_SUBNET> to any port 1514 proto tcp comment "Wazuh Agent Events"
sudo ufw allow from <AGENT_SUBNET> to any port 1515 proto tcp comment "Wazuh Agent Enrollment"

sudo ufw --force enable
sudo ufw status verbose
```

| Порт | Сервис | Источник |
|---|---|---|
| `22/tcp` | SSH | IP администраторов |
| `443/tcp` | Wazuh Dashboard | IP администраторов |
| `1514/tcp` | Приём событий от агентов | подсеть агентов |
| `1515/tcp` | Регистрация (enrollment) агентов | подсеть агентов |

> [!WARNING] Порядок команд критичен
> Правила `allow` добавляются **до** `ufw --force enable`. Если включить default deny раньше, чем разрешить `22`, ты закроешь себе SSH. Если же ранее уже стояло широкое правило `allow 22 from anywhere` — оно перекроет ограничение по IP, и его надо удалить: `ufw status numbered` → `ufw delete <N>`.

---

## 9. Сетевой харденинг ядра (sysctl)

`/etc/sysctl.d/99-network-hardening.conf` — это **поведение сетевого стека**. Параметры не меняют топологию (IP, маршруты, DNS), а только ужесточают обработку пакетов.

| Параметр | Значение | Что защищает | Риск сломать |
|---|---|:---:|---|:---:|
| `net.ipv4.conf.all.accept_redirects`<br>`net.ipv4.conf.default.accept_redirects`<br>`net.ipv6.conf.all.accept_redirects`<br>`net.ipv6.conf.default.accept_redirects` | `0` | ICMP redirect MITM — запрет принимать «ходи через другой шлюз» | низкий |
| `net.ipv4.conf.all.send_redirects`<br>`net.ipv4.conf.default.send_redirects` | `0` | Сервер не маршрутизатор и не «советует» маршруты | низкий |
| `net.ipv4.conf.all.secure_redirects`<br>`net.ipv4.conf.default.secure_redirects` | `0` | Secure ICMP redirect от «доверенных» шлюзов | низкий |
| `net.ipv4.conf.all.accept_source_route`<br>`net.ipv4.conf.default.accept_source_route` | `0` | Source routing — отправитель задаёт маршрут в обход firewall | низкий |
| `net.ipv4.conf.all.rp_filter`<br>`net.ipv4.conf.default.rp_filter` | **`2`** | Reverse Path Filter — антиспуфинг (loose) | средний (см. §9.1) |
| `net.ipv4.tcp_syncookies` | `1` | SYN flood — cookie вместо хранения состояния очереди | очень низкий |
| `net.ipv4.conf.all.log_martians` | `1` | Логирование «марсианских» пакетов (только обнаружение) | низкий |

```bash
sudo sysctl -p /etc/sysctl.d/99-network-hardening.conf
```

### 9.1. `rp_filter` — единственный параметр с реальным риском

Для каждого входящего пакета ядро проверяет обратный маршрут к источнику. Режимы:

| Режим | Что проверяет | Когда использовать |
|:---:|---|---|
| `0` | Отключён | **Не использовать** |
| `1` | **Strict** — обратный маршрут через **тот же** интерфейс | Один NIC, без Docker, строго симметричная маршрутизация |
| **`2`** | **Loose** — обратный маршрут **существует** | **Стандарт этого проекта:** Docker, несколько NIC, асимметрия |

**Что ломается при `1`:** Docker / macvlan / bridge (контейнеры ходят через bridge, обратный путь не совпадает с физическим NIC), агенты Wazuh в другой подсети при асимметричной маршрутизации — соединения молча дропаются. Поэтому наш единый стандарт — **`2` (loose)**: антиспуфинг работает, симметрия не требуется.

Если агенты перестали подключаться после смены режима:

```bash
# Сменить на loose без перезагрузки
sudo sysctl -w net.ipv4.conf.all.rp_filter=2
sudo sysctl -w net.ipv4.conf.default.rp_filter=2
```

### 9.2. Что в харденинг ядра НЕ входит

> [!NOTE] IP / шлюз / DNS (netplan)
> Это задача **провижининга**, а не харденинга. Скрипт, меняющий `netplan`, может отрезать сервер от сети (опечатка в шлюзе → сеть пропала). Настраивается один раз при создании сервера.

> [!NOTE] Отключение IPv6
> Потенциально ломает Wazuh: loopback `::1` используется внутренними сервисами, `bind_addr = ::` может быть в конфиге. **Оставляем включённым.** Отключать — только после проверки, что и менеджер, и агенты работают исключительно по IPv4.

---

## 10. Проверка

Автоматический аудит:

```bash
sudo ./hardening/verify-hardening.sh
```

Ручные проверки ключевых мест:

```bash
sudo sysctl -n net.ipv4.conf.all.accept_redirects     # 0
sudo sysctl -n net.ipv4.conf.all.rp_filter            # 2
sudo sysctl -n net.ipv4.tcp_syncookies                # 1
sudo sysctl -n net.ipv4.conf.all.log_martians         # 1

ss -tlnp | grep 1514                                  # порт слушается
sudo tail -f /var/ossec/logs/ossec.log | grep -i "agent\|connect"
dmesg | grep -i "martian\|rp_filter"                  # дропы?
```

> [!WARNING] После перезагрузки
> Некоторые дистрибутивы (Debian, RHEL) могут **перезаписывать** `rp_filter` при поднятии интерфейса через `ifupdown` / `systemd-networkd`. Проверь `sysctl -n net.ipv4.conf.all.rp_filter` **после ребута**. Если сбросилось — добавь параметр в `/etc/network/interfaces` (`post-up`) или в `.network`-файл `systemd-networkd`.

---

## 11. Откат

```bash
# Полный откат сетевого харденинга
sudo rm /etc/sysctl.d/99-network-hardening.conf
sudo sysctl --system

# Откат только rp_filter
sudo sysctl -w net.ipv4.conf.all.rp_filter=0
sudo sysctl -w net.ipv4.conf.default.rp_filter=0
```

SSH-конфиг: скрипт `harden-wazuh.sh` сохраняет первую версию файла как `00-hardening.conf.orig` — вернуть её и перезагрузить sshd:

```bash
sudo cp /etc/ssh/sshd_config.d/00-hardening.conf.orig /etc/ssh/sshd_config.d/00-hardening.conf
sudo sshd -t && sudo systemctl reload ssh
```

---

## 12. Грабли, которые стоит запомнить

* **Локаут по SSH** — самая дорогая ошибка. Всегда проверяй вход новым окном до закрытия старого.
* `reload` вместо `restart` для sshd: нерабочий конфиг не убивает доступ.
* `sshd -T` показывает **эффективную** конфигурацию; `sshd -T -C user=root,host=localhost,addr=127.0.0.1` — с учётом `Match`-блоков.
* UFW: `allow` до `enable`, иначе останешься без порта 22.
* `rp_filter = 1` + Docker/асимметрия = «молчаливые» потери пакетов; наш стандарт — `2`.
* Единый часовой пояс (UTC) — обязательное условие корректной корреляции в SIEM.

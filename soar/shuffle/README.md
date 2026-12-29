---
tags: [lab, shuffle, soar, wazuh, hardening, hyper-v]
status: боевой
vm: SOAR01 (192.168.2.211)
created: 2026-12-12
---

# 🛡️ Shuffle (SOAR) — развёртывание и интеграция с Wazuh

> [!IMPORTANT]
> Конвейер **Sysmon → Wazuh → VirusTotal → Shuffle** работает end-to-end.
> Боевой тест 12.12.2026: запуск `Get-AppxVersion.exe` → алерт 101002 (level 14) → прогон в Executions за 2 секунды.

Документ закрывает **и развёртывание стека, и интеграцию с Wazuh** — отдельный файл под интеграцию не нужен.

> [!NOTE]
> Плейсхолдеры вместо реальных значений: вебхук — `webhook_REPLACE_ME`, хосты — `SOAR01` / `SIEM01` / `CLIENT01`, пользователь — `sysadmin`.
> VT API-ключ в репозиторий не попадает.

**Связанные документы:**
- `docs/hardening-baseline.md` — общий харденинг Linux-хостов стенда (SSH, fail2ban, UFW, Lynis)
- `docs/05` — харденинг хоста Wazuh (SIEM01)
- `docs/06-wazuh-server-deployment.md` — развёртывание стека Wazuh на SIEM01
- `integrations/virustotal/` — `custom-virustotal.py` и правило 101002 (источник алерта для вебхука)
- `detections/README.md` — инвентарь правил

## 0. Архитектура

```
                     Роутер 192.168.2.1
                            │
    ┌───────────────────────┼────────────────────┐
    │                                            │
 Основной ПК                                  Ноутбук             
 192.168.2.10                                 192.168.2.27
 Hyper-V хост:                                Hyper-V хост:
 ├─ WinServer .200                            └─ Kali VM
 ├─ Wazuh VM   .210
 ├─ Shuffle VM .211
 └─ Win11-клиент VM
```

**Конвейер:**
```
Файл запущен → Sysmon → Wazuh → custom-virustotal.py → VirusTotal
→ правило 101002 (level 14) → integration shuffle → вебхук → Shuffle workflow
```

## 1. Создание VM

| Параметр | Значение |
|---|---|
| Имя | `SOAR01` |
| Generation | 2 |
| **RAM** | **8192 МБ, Dynamic Memory ВЫКЛ** |
| vCPU | 2 |
| Диск | 60 ГБ, динамический VHDX |
| Сеть | Внешний свитч, статика **192.168.2.211** |

> [!WARNING]
> Gen 2 + Ubuntu: Settings → Security → **снять Enable Secure Boot** ДО первого запуска.

Ubuntu Server 22.04, пользователь `sysadmin`, галочка Install OpenSSH server.
Если галочку пропустили:

```bash
apt install -y openssh-server
systemctl enable --now ssh
```

> [!TIP]
> Контрольная точка Hyper-V: «чистая система» — сразу после установки.

## 2. SSH по ключу

Один ключ на все VM (замок копируется, ключ один):

```powershell
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh sysadmin@192.168.2.211 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys"
```

Файл `%USERPROFILE%\.ssh\config`:

```
Host shuffle
    HostName 192.168.2.211
    User sysadmin
```

## 3. Харденинг

Базовый набор для Linux-хостов стенда описан отдельно — SSH-drop-in, unattended-upgrades, fail2ban, UFW-дефолты, Lynis: **`docs/hardening-baseline.md`**.
Ниже — только специфика SOAR01.

### 3.1 SSH

Файл `/etc/ssh/sshd_config.d/00-hardening.conf` — из baseline, отличие только в `AllowUsers`:

```
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
MaxAuthTries 3
AllowUsers sysadmin
```

```bash
sshd -t
systemctl restart ssh
```

> [!WARNING]
> Проверять вход во ВТОРОМ окне. `AllowUsers` с опечаткой = никто не войдёт; спасение — консоль Hyper-V (монитор мимо сети).

### 3.2 UFW

На самой VM открыт только SSH; порты контейнеров охраняет DOCKER-USER (п. 6).

```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow from 192.168.2.10 to any port 22 proto tcp comment 'SSH main PC'
ufw allow from 192.168.2.27 to any port 22 proto tcp comment 'SSH laptop'
ufw enable
```

> [!WARNING]
> Контейнерные порты в UFW НЕ добавлять: трафик к контейнерам идёт через FORWARD, минуя INPUT — правила UFW для них мёртвые.

### 3.3 Lynis

```bash
apt install -y lynis
lynis audit system
```

Результат: **Hardening index 67**. Отложено (см. §11): `libpam-pwquality`, `auditd`.

## 4. Docker

```bash
apt update && apt install -y ca-certificates curl git
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null
apt update
apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
docker --version && docker compose version
```

> [!CAUTION]
> НЕ ставить `iptables-persistent` вместе с UFW: apt считает их взаимоисключающими и **молча сносит ufw** (строка `Remove:` в выводе).
> Диагностика: `dpkg -l | grep <пакет>` (`ii` = жив, `rc` = удалён с конфигами), `grep ufw /var/log/apt/history.log`.

## 5. Развёртывание Shuffle

```bash
cd /root
git clone https://github.com/Shuffle/Shuffle.git
cd Shuffle
docker compose up -d
docker ps --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
```

Подъём стека: 5–15 минут, ~3 ГБ образов.

**Карта портов:**

| Контейнер | Порт | Назначение |
|---|---|---|
| shuffle-frontend | **3001** | панель + вебхуки |
| shuffle-frontend | 3443 | https |
| shuffle-backend | 5001 | API |
| shuffle-opensearch | 9200 | база |
| tenzir-node | 5160, 1514 | приём логов |

### 5.1 Память — обязательный этап

| RAM | Симптом |
|---|---|
| 4 GB dynamic | opensearch `Restarting (137)` — OOM |
| 6 GB static | «Waiting for database», HTML вместо JSON |
| **8 GB static** | ✅ работает |

> [!TIP]
> Java-стекам — **статическая RAM** (Dynamic Memory/ballooning душит JVM).
> Диагностика OOM: `dmesg | grep -i oom`

Если панель висит «Waiting for database»:

```bash
chown -R 1000:1000 /root/Shuffle/shuffle-database
swapoff -a
sysctl -w vm.max_map_count=262144 && echo "vm.max_map_count=262144" >> /etc/sysctl.conf
sysctl -w vm.swappiness=1 && echo "vm.swappiness=1" >> /etc/sysctl.conf
docker restart shuffle-opensearch
```

Здоровье базы:

```bash
docker logs shuffle-opensearch --tail 20
```

> [!NOTE]
> `swapoff -a` не персистентна — после ребута swap вернётся. Постоянное отключение в этом документе не закрыто.

### 5.2 Регистрация

`http://192.168.2.211:3001` → Register → **первый пользователь = админ**.

Чекпоинт: «Shuffle стек работает».

## 6. Файрвол Docker (DOCKER-USER)

> [!CAUTION]
> Docker обходит UFW: порты контейнеров публикуются на 0.0.0.0 и без фикса открыты всей домашней сети.

Скрипт `/usr/local/sbin/docker-user-fw.sh` (chmod +x):

```bash
#!/bin/bash
for i in $(seq 1 30); do
  iptables -nL DOCKER-USER >/dev/null 2>&1 && break
  sleep 1
done
iptables -nL DOCKER-USER >/dev/null 2>&1 || { echo "DOCKER-USER not found"; exit 1; }
iptables -F DOCKER-USER
iptables -A DOCKER-USER -s 172.16.0.0/12 -j ACCEPT   # сеть Docker (контейнеры между собой!)
iptables -A DOCKER-USER -s 127.0.0.1 -j ACCEPT
iptables -A DOCKER-USER -s 192.168.2.10 -j ACCEPT    # основной ПК
iptables -A DOCKER-USER -s 192.168.2.210 -j ACCEPT   # Wazuh (вебхук-источник!)
iptables -A DOCKER-USER -s 192.168.2.27 -j ACCEPT    # ноутбук (Kali)
iptables -A DOCKER-USER -j DROP
echo "DOCKER-USER whitelist applied"
```

Юнит `/etc/systemd/system/docker-user-fw.service`:

```ini
[Unit]
Description=Docker DOCKER-USER whitelist (lab firewall)
After=docker.service docker.socket

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/docker-user-fw.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now docker-user-fw
iptables -L DOCKER-USER -n --line-numbers
```

Ожидаемый результат: 5 правил ACCEPT + DROP последним.

> [!WARNING]
> Без правила `172.16.0.0/12` контейнеры теряют связь между собой → симптом: HTML вместо JSON в API.

## 7. Workflow `wazuh-alerts`

1. Workflows → Create workflow → `wazuh-alerts` → **Create from scratch** (не AI Generate).
2. Узел Change Me → **Shuffle Tools → Repeat back to me**.
3. Triggers → перетащить **Webhook** → скопировать **Webhook URL**.
4. Стрелка Webhook → Repeat back to me → **Save**.

Локальный URL:

```
http://192.168.2.211:3001/api/v1/hooks/webhook_REPLACE_ME
```

Тест канала (с Wazuh-VM):

```bash
curl -X POST "http://192.168.2.211:3001/api/v1/hooks/webhook_REPLACE_ME" -H "Content-Type: application/json" -d '{"rule":{"level":14,"id":"101002","description":"test"},"agent":{"name":"CLIENT01"}}'
```

→ Executions: зелёный прогон. Данные лежат в **`$exec`**: `$exec.rule.level`, `$exec.data.file_path`, `$exec.data.virustotal.*`.

## 8. Интеграция Wazuh → Shuffle

На SIEM01 (.210) — **ВТОРОЙ отдельный блок** рядом с `custom-virustotal` (не вливать в него!).

```bash
cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak.shuffle
nano /var/ossec/etc/ossec.conf
```

Перед `</ossec_config>`:

```xml
<integration>
  <name>shuffle</name>
  <hook_url>http://192.168.2.211:3001/api/v1/hooks/webhook_REPLACE_ME</hook_url>
  <rule_id>101002</rule_id>
  <alert_format>json</alert_format>
</integration>
```

```bash
systemctl restart wazuh-manager
sleep 5
grep -i shuffle /var/ossec/logs/ossec.log | tail -n 20
```

> [!TIP]
> Уроки из проекта VT:
> - правка `ossec.conf` **без рестарта менеджера не работает**;
> - интеграция шлёт только НОВЫЕ алерты (задним числом не отправляет);
> - блоки `<integration>` независимы и работают параллельно.

> [!NOTE]
> Правило 101002 в `detections/README.md` пока не внесено — при обновлении инвентаря добавить его как VT-enrichment (level 14), плюс ветку 101xxx.

## 9. Боевой тест

**Рабочий триггер:** запуск `Get-AppxVersion.exe` (ASUS Update) на ноутбуке (Wazuh-агент `CLIENT01`) → VT 1/73 → **101002 level 14** → вебхук → прогон в Executions. ✅ 12.12.2026

> [!WARNING]
> EICAR НЕ работает как триггер: файл `.com` — 16-битный DOS, на x64 Windows не запускается → Sysmon Event ID 1 не рождается → конвейер молчит.
> EICAR годится для проверки антивируса, не для проверки Sysmon-конвейера.
> Альтернативы: файл в syscheck-папку (FIM-путь), msfvenom-пейлоад (red team тест, см. §11).

## 10. Шпаргалка диагностики

| Симптом | Проверка |
|---|---|
| Контейнер `Restarting (137)` | OOM → RAM статикой 8 GB; `dmesg \| grep -i oom` |
| «Waiting for the Shuffle database» | `chown 1000:1000`; `swapoff -a`; `vm.max_map_count=262144`; restart opensearch |
| `Unexpected token '<'` (HTML в API) | правило `172.16.0.0/12` в DOCKER-USER; подождать поднятие базы |
| Прогоны не появляются | URL до последнего символа; `grep -i shuffle ossec.log`; `iptables -L DOCKER-USER -n -v` (счётчик .210) |
| Алерт есть, Shuffle молчит | рестарт менеджера после правки? интеграция шлёт только новые алерты |
| После ребута хоста отвалилось | `ip a` в VM; UFW-правила от своих IP; ssh-алиасы |

Финальный чек здоровой VM:

```bash
systemctl is-active ufw docker-user-fw fail2ban docker
docker ps --format '{{.Names}}\t{{.Status}}'
ufw status numbered
iptables -L DOCKER-USER -n --line-numbers
```

## 11. Дорожная карта

> [!NOTE]
> Всё ниже — **планы, не реализовано** (на 26.12.2026 боевыми являются только §1–10).

- [ ] 🔥 Фильтр level ≥ 10 в workflow (кубик Filter на `$exec.rule.level`)
- [ ] 🔥 Telegram-уведомления (бот @BotFather, кубик Telegram)
- [ ] ⭐ **Изоляция хостов** (главная цель!): Wazuh API (порт 55000) + группа `quarantine`, кубик HTTP, защита «не изолировать менеджер»
- [ ] ⭐ Реакции: kill процесса / блок IP (Active Response + логика Shuffle)
- [ ] 💎 Google Sheets — журнал инцидентов
- [ ] 💎 Red team тест: msfvenom с Kali → конвейер ловит «настоящую» атаку
- [ ] 🧹 Сменить VT API-ключ (засветился в чате)
- [ ] 🧹 Lynis-рекомендации: pwquality, auditd (auditd потом читает Wazuh)

## 12. Уроки

1. apt может сносить пакеты при установке — следить за строкой `Remove:`.
2. `restart` + мгновенный `status` = race condition — пауза 3 сек.
3. Java-стекам — статическая RAM (ballooning убивает JVM).
4. Docker обходит UFW — DOCKER-USER + не забывать `172.16/12` для межконтейнерной связи.
5. dpkg-коды: `ii` жив, `rc` удалён с конфигами.
6. EICAR ≠ триггер Sysmon на x64.
7. После каждого шага харденинга — проверка статусом, а не «вроде вводил».

---

**Итог:** мини-SOC из 4 машин, собранный своими руками: SIEM (глаза) + SOAR (руки). Осталось добавить Telegram и изоляцию хостов — и система охраняет лабу сама.

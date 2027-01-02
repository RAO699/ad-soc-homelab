# AD SOC Homelab

**Учебный SOC-стенд: Active Directory + Wazuh SIEM + Shuffle SOAR.**
Полный цикл обнаружения и реагирования: событие на конечной точке  нормализация  детект  обогащение  автоматическое уведомление.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## О проекте

Изолированный homelab-стенд, собранный для практики в Blue Team / SOC:

- домен **Active Directory** на Windows Server 2022 (AD DS, DNS, AD CS);
- централизованный сбор событий в **Wazuh** (manager + indexer + dashboard);
- телеметрия с конечных точек: **Sysmon** + Windows Event Log через агенты;
- кастомные правила корреляции с маппингом на **MITRE ATT&CK**;
- обогащение индикаторов через API **VirusTotal**;
- автоматизация реагирования в **Shuffle SOAR**;
- харденинг хостов по CIS-подобным бейзлайнам.

Все имена хостов, пользователей и адреса в репозитории **вымышленные** (домен `corp.local`).

## Архитектура

```mermaid
flowchart LR
    subgraph LAN["corp.local - 192.168.2.0/24"]
        DC01["DC01<br/>AD DS / DNS / AD CS<br/>192.168.2.200"]
        SIEM["SIEM01<br/>Wazuh Manager + Indexer + Dashboard<br/>192.168.2.210"]
        SOAR["SOAR01<br/>Shuffle SOAR<br/>192.168.2.211"]
        CLIENT["CLIENT01<br/>Windows 11 + Sysmon<br/>DHCP"]
        KALI["KALI01<br/>Эмуляция атак<br/>192.168.2.27"]
    end
    HOST["Hyper-V host<br/>192.168.2.10"]
    CLIENT -->|Sysmon / EventChannel| SIEM
    DC01 -->|Windows Event Log| SIEM
    SIEM -->|алерты, webhook| SOAR
    SOAR -->|уведомление| NOTIFY["Telegram / email"]
    KALI -.->|имитация атак| CLIENT
    KALI -.->|имитация атак| DC01
```

## Компоненты

| Роль | Хост | ОС | Назначение |
|------|------|----|------------|
| Контроллер домена | `DC01` | Windows Server 2022 | AD DS, DNS, AD CS (PKI) |
| SIEM | `SIEM01` | Ubuntu Server | Wazuh manager, indexer, dashboard |
| SOAR | `SOAR01` | Ubuntu Server | Shuffle, автоматизация реагирования |
| Клиент | `CLIENT01` | Windows 11 | Рабочая станция, Sysmon, агент Wazuh |
| Атакующий | `KALI01` | Kali Linux | Валидация детектов (red-team имитация) |
| Гипервизор | host | Windows 11 + Hyper-V | Хостинг виртуальных машин |

## Как устроен поток данных

1. **Agent** на Windows-хосте читает Sysmon и Security-журналы и отправляет события на `SIEM01:1514`.
2. **Wazuh manager** декодирует событие (`eventchannel`), применяет правила (сток  кастомные).
3. Сработавшее правило формирует **алерт** с уровнем и тегами MITRE ATT&CK.
4. Алерт уходит через **интеграции**: webhook в Shuffle и/или обогащение в VirusTotal.
5. **Shuffle** выполняет плейбук: уведомление аналитика, при необходимости [G изоляция.

## Детекты

Ключевые кастомные правила (XML-исходники [G в `detections/wazuh/rules/`):

| ID | Что детектирует | MITRE ATT&CK |
|----|-----------------|--------------|
| `100004` | Обфусцированные команды PowerShell (`-enc`, Base64) | T1059.001, T1027 |
| `100006` | Персистентность через ключи автозапуска `Run` / `RunOnce` | T1547.001 |
| `100007` | Исходящее соединение на нестандартный порт от не-браузерного процесса | T1041, T1571 |
| `100203` | Видимость сетевых подключений (Sysmon EID3, уровень 3) | T1071 |
| `100205` | Видимость изменений реестра (EID 12/13/14, уровень 3) | [G |

Полный перечень правил: `100001`, `100002`, `100004`, `100005`, `100006`, `100007`, `100101`, `100102`, `100203`, `100205`, `101001`, `101002`.

## Покрытие MITRE ATT&CK

| Тактика | Пример техники | Правило |
|---------|----------------|---------|
| Execution | T1059.001 PowerShell | `100004` |
| Persistence | T1547.001 Registry Run Keys | `100006` |
| Defense Evasion | T1027 Obfuscated Files | `100004` |
| Command and Control | T1071 Application Layer Protocol | `100203`, `100007` |
| Exfiltration | T1041 C2 over Non-Standard Port | `100007` |

## Структура репозитория

```
.
├── README.md
├── LICENSE
├── SECURITY.md
├── .env.example
├── .github/workflows/        # CI: линт правил и поиск секретов
├── docs/                     # документация по компонентам стенда
├── detections/wazuh/rules/   # кастомные правила Wazuh (XML)
├── integrations/virustotal/  # интеграция обогащения IoC
├── soar/shuffle/             # плейбуки Shuffle
├── hardening/                # скрипты харденинга
└── gpo/                      # групповая политика / развёртывание агентов
 screenshots/              # скриншоты дашбордов и алертов
```

## Roadmap

- [x] AD DS, DNS, PKI (AD CS) на Windows Server 2022
- [x] Wazuh SIEM: manager, indexer, dashboard
- [x] Массовое развёртывание агентов через GPO
- [x] Sysmon + кастомные правила корреляции
- [x] Интеграция обогащения через VirusTotal
- [x] Автоматизация реагирования в Shuffle
- [x] Харденинг Ubuntu и Windows
- [ ] Расширение покрытия ATT&CK
- [ ] CI: `gitleaks` + валидация XML правил

## Документация

- [`docs/architecture.md`](docs/architecture.md) [G полное описание архитектуры, потоков данных и trust-границ
- `docs/01-ad-ds-dns.md` [G Active Directory, DNS
- `docs/02-ad-tiering-hardening.md` [G тиринг и харденинг Windows
- `docs/03-pki-adcs-wac-backup.md` [G PKI, AD CS, Windows Admin Center, бэкапы
- `docs/04-agent-deploy-gpo.md` [G развёртывание агентов через GPO
- `docs/05-ubuntu-hardening.md` [G харденинг Ubuntu-хостов
- [`docs/wazuh-internals.md`](docs/wazuh-internals.md) [G подводные камни правил Wazuh

## Дисклеймер

Проект создан в **изолированной лабораторной среде** в учебных целях. Все данные, имена и адреса анонимизированы и не относятся к реальной инфраструктуре.

## Лицензия

[MIT](LICENSE)

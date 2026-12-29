# AD SOC Homelab

Учебный SOC-стенд: Active Directory + Wazuh SIEM + Shuffle SOAR. Полный цикл обнаружения и реагирования: событие на конечной точке → нормализация → детект → обогащение → автоматическое уведомление.

License: MIT

## О проекте

Изолированный homelab-стенд, собранный для практики в Blue Team / SOC:

- домен Active Directory на Windows Server 2022 (AD DS, DNS, AD CS);
- централизованный сбор событий в Wazuh (manager + indexer + dashboard);
- телеметрия с конечных точек: Sysmon + Windows Event Log через агенты;
- кастомные правила корреляции с маппингом на MITRE ATT&CK;
- обогащение индикаторов через API VirusTotal;
- автоматизация реагирования в Shuffle SOAR;
- харденинг хостов по CIS-inspired бейзлайнам (CIS Windows Server 2022 Benchmark, CIS Ubuntu 22.04 LTS Benchmark — частичное соответствие).

Все имена хостов, пользователей и адреса в репозитории вымышленные (домен `corp.local`).

## Архитектура

### Компоненты

| Роль | Хост | ОС | Назначение |
| :--- | :--- | :--- | :--- |
| Контроллер домена | `DC01` | Windows Server 2022 | AD DS, DNS, AD CS (PKI) |
| SIEM | `SIEM01` | Ubuntu Server | Wazuh manager, indexer, dashboard |
| SOAR | `SOAR01` | Ubuntu Server | Shuffle, автоматизация реагирования |
| Клиент | `CLIENT01` | Windows 11 | Рабочая станция, Sysmon, агент Wazuh |
| Атакующий | `KALI01` | Kali Linux | Валидация детектов (red-team имитация) |
| Гипервизор | `host` | Windows 11 + Hyper-V | Хостинг виртуальных машин |

### Как устроен поток данных

1. Agent на Windows-хосте читает Sysmon и Security-журналы и отправляет события на `SIEM01:1514` (TCP/UDP).
2. Wazuh manager декодирует событие (`eventchannel`), применяет правила (сток кастомные).
3. Сработавшее правило формирует алерт с уровнем и тегами MITRE ATT&CK.
4. Алерт уходит через интеграции: webhook в Shuffle и/или обогащение в VirusTotal (через `integrations/virustotal/`).
5. Shuffle выполняет плейбук: уведомление аналитика, при необходимости → изоляция хоста.

## Детекты

Ключевые кастомные правила (XML-исходники → в `detections/wazuh/rules/`):

| ID | Что детектирует | MITRE ATT&CK |
| :--- | :--- | :--- |
| 100004 | Обфусцированные команды PowerShell (`-enc`, Base64) | T1059.001, T1027 |
| 100006 | Персистентность через ключи автозапуска Run / RunOnce | T1547.001 |
| 100007 | Исходящее соединение на нестандартный порт от не-браузерного процесса | T1041, T1571 |
| 100203 | Видимость сетевых подключений (Sysmon EID 3, уровень 3) | T1071 |
| 100205 | Видимость изменений реестра (EID 12/13/14, уровень 3) | T1112 |

Полный перечень правил: `100001, 100002, 100004, 100005, 100006, 100007, 100101, 100102, 100203, 100205, 101001, 101002`.

> Полные XML-исходники и описания остальных правил — в `detections/wazuh/rules/`.

## Покрытие MITRE ATT&CK

| Тактика | Пример техники | Правило |
| :--- | :--- | :--- |
| Execution | T1059.001 PowerShell | 100004 |
| Persistence | T1547.001 Registry Run Keys | 100006 |
| Defense Evasion | T1027 Obfuscated Files | 100004 |
| Command and Control | T1071 Application Layer Protocol | 100203, 100007 |
| Exfiltration | T1041 C2 over Non-Standard Port | 100007 |

> Покрытие ATT&CK — частичное (Execution, Persistence, Defense Evasion, C2, Exfiltration). Расширение покрытия (Privilege Escalation, Credential Access, Discovery, Lateral Movement, Collection, Impact) — в Roadmap.

## Структура репозитория
├── README.md
├── LICENSE
├── SECURITY.md
├── .env.example
├── .github/workflows/ # CI: линт правил и поиск секретов (gitleaks)
├── docs/ # документация по компонентам стенда
├── detections/wazuh/rules/ # кастомные правила Wazuh (XML)
├── integrations/virustotal/ # интеграция обогащения IoC
├── soar/shuffle/ # плейбуки Shuffle
├── hardening/ # скрипты харденинга (windows/ и ubuntu/)
├── gpo/ # групповая политика / развёртывание агентов
└── screenshots/ # скриншоты дашбордов и алертов


## Roadmap

- [x] AD DS, DNS, PKI (AD CS) на Windows Server 2022
- [x] Wazuh SIEM: manager, indexer, dashboard
- [x] Массовое развёртывание агентов через GPO
- [x] Sysmon + кастомные правила корреляции
- [x] Интеграция обогащения через VirusTotal
- [x] Автоматизация реагирования в Shuffle
- [x] Харденинг Ubuntu и Windows
- [ ] Расширение покрытия ATT&CK
- [x] CI: gitleaks + валидация XML правил

## Документация

- [`docs/architecture.md`](docs/architecture.md) — полное описание архитектуры, потоков данных и trust-границ
- [`docs/01-ad-ds-dns.md`](docs/01-ad-ds-dns.md) — Active Directory, DNS
- [`docs/02-ad-tiering-hardening.md`](docs/02-ad-tiering-hardening.md) — тиринг и харденинг Windows
- [`docs/03-pki-adcs-wac-backup.md`](docs/03-pki-adcs-wac-backup.md) — PKI, AD CS, Windows Admin Center, бэкапы
- [`docs/04-agent-deploy-gpo.md`](docs/04-agent-deploy-gpo.md) — развёртывание агентов через GPO
- [`docs/05-ubuntu-hardening.md`](docs/05-ubuntu-hardening.md) — харденинг Ubuntu-хостов
- [`docs/wazuh-internals.md`](docs/wazuh-internals.md) — подводные камни правил Wazuh
- [`docs/06-shuffle-soar.md`](docs/06-shuffle-soar.md) — плейбуки Shuffle SOAR
- [`docs/07-virustotal.md`](docs/07-virustotal.md) — интеграция обогащения VirusTotal

## Дисклеймер

Проект создан в изолированной лабораторной среде в учебных целях. Все данные, имена и адреса анонимизированы и не относятся к реальной инфраструктуре.

## Лицензия

MIT

# Централизованное развёртывание Sysmon и Wazuh Agent через GPO

> [!NOTE]
> **Что делаем и зачем:** мониторинг бесполезен там, где агента нет. Ставить Sysmon и Wazuh Agent руками на каждую машину — путь в никуда: одна переустановка ОС, и половина парка становится «слепой». Поэтому оба агента разворачиваются централизованно через групповые политики, а дистрибутивы хранятся в системной папке домена `SYSVOL` — без создания дополнительных SMB-шар.

**Архитектура доставки в трёх строках:**

| Слой | Где лежит | Чем запускается |
| :--- | :--- | :--- |
| **Аудит событий (лог)** | GPO | `C_Tier2_Workstations_Audit` |
| **Sysmon** | `SYSVOL\...\scripts` | Startup-скрипт политики `C_Tier2_Workstations_Deploy_Sysmon` |
| **Wazuh Agent** | `SYSVOL\...\scripts` | Startup-скрипт политики `C_Tier2_Workstations_Deploy_Wazuh` |

> Startup-скрипты уровня компьютера исполняются на этапе загрузки ОС **до входа пользователя** и от имени `NT AUTHORITY\SYSTEM` (имеет права локального администратора) — значит, установка срабатывает даже на машинах, куда ещё ни разу не входил пользователь.

> **Область применения.** Аналогичные политики деплоя применяются к подразделению `Tier1\Servers` (GPO `C_Tier1_Servers_Deploy_Sysmon`, `C_Tier1_Servers_Deploy_Wazuh`) и к контроллерам домена через OU `Domain Controllers` (GPO `C_Tier0_DC_Deploy_Sysmon`, `C_Tier0_DC_Deploy_Wazuh`). Для Tier 1 и Tier 0 используются **отдельные** конфигурации `sysmonconfig-server.xml` (расширенный *include* для событий AD DS, Kerberos, LSASS, DNS Server) и **отдельные** группы агентов Wazuh (`tier1`, `dc`) с собственными `agent.conf`. Детали — в § 5.1.

---

## Содержание
- [1. Предусловие: политика аудита](#1-предусловие-политика-аудита)
- [2. SYSVOL как точка раздачи](#2-sysvol-как-точка-раздачи)
- [3. Развёртывание Sysmon](#3-развёртывание-sysmon)
- [4. Развёртывание Wazuh Agent](#4-развёртывание-wazuh-agent)
- [5. Централизованный сбор логов (`agent.conf`)](#5-централизованный-сбор-логов-agentconf)
- [6. Порядок применения и диагностика](#6-порядок-применения-и-диагностика)
- [7. Ключевые выводы](#7-ключевые-выводы)

---

## 1. Предусловие: политика аудита

Без включённого расширенного аудита Windows телеметрия Sysmon и агента будет неполной. В политике `C_Tier2_Workstations_Audit` (см. [`01-ad-ds-dns.md`](01-ad-ds-dns.md)) должны быть включены:

1. `Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → Security Options → Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings` = **Enabled**.
2. `Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Logon/Logoff → Audit Logon` = **Success, Failure**.
3. `Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Logon/Logoff → Audit Logoff` = **Success**. <!-- ИСПРАВЛЕНО: добавлен Audit Logoff -->
4. `Computer Configuration → Policies → Administrative Templates → System → Audit Process Creation → Include command line in process creation events` = **Enabled**.
5. *(Рекомендуется)* `Computer Configuration → Policies → Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging` = **Enabled** *(запись тела выполняемых PowerShell-скриптов в журнал, Event ID 4104)*.
6. *(Рекомендуется)* `Computer Configuration → Policies → Administrative Templates → Windows Components → Windows PowerShell → Turn on Module Logging` = **Enabled** *(Event ID 4103)*.

> [!IMPORTANT]
> **Аудит Kerberos (для Tier 0 / DC).** Для детекта Kerberoasting и AS-REP Roasting на контроллерах домена (GPO `C_Tier0_DC_Audit`) дополнительно включить:
> - `Advanced Audit Policy Configuration → Account Logon → Audit Kerberos Authentication Service` = **Success, Failure** (Event ID 4768);
> - `Advanced Audit Policy Configuration → Account Logon → Audit Kerberos Service Ticket Operations` = **Success, Failure** (Event ID 4769).

> [!NOTE]
> **Дополнительный аудит (для промышленных сред).** Для полноты рекомендуется включить:
> - `Advanced Audit Policy Configuration → Object Access → Audit File Share` = **Success, Failure** (доступ к `SYSVOL` и сетевым ресурсам);
> - `Advanced Audit Policy Configuration → Object Access → Audit Registry` = **Success, Failure** (изменения ключей `Run`, `WDigest` и т. п.);
> - `Advanced Audit Policy Configuration → Object Access → Audit File System` = **Success, Failure** (точечно для критичных каталогов).

> [!IMPORTANT]
> **Зачем командная строка и логирование PowerShell:** без *command line* в событиях создания процесса (`Event ID 4688`) и `Event ID 4104` не видно, какие именно команды или обфусцированные скрипты запускались на узле. Это критично для детекта PowerShell-атак, Kerberoasting и lateral movement.

---

## 2. SYSVOL как точка раздачи

Все дистрибутивы и скрипты размещаются в системной папке сценариев домена на контроллере `DC01`:

    C:\Windows\SYSVOL\sysvol\corp.local\scripts\
    ├── wazuh-agent.msi          # MSI-дистрибутив агента Wazuh
    ├── install_wazuh.bat        # скрипт тихой установки агента
    ├── Sysmon64.exe             # исполняемый файл Sysmon (Sysinternals)
    ├── sysmonconfig.xml         # конфигурация Sysmon (Tier 2)
    ├── sysmonconfig-server.xml  # конфигурация Sysmon (Tier 1 / Tier 0)
    ├── deploy_sysmon.bat        # скрипт установки и обновления конфига (Tier 2)
    └── deploy_sysmon_server.bat # скрипт установки и обновления конфига (Tier 1 / Tier 0)

Клиентские машины обращаются к этому каталогу по сетевому UNC-пути:

    \\corp.local\SYSVOL\corp.local\scripts\

> [!WARNING]
> **Что можно и нельзя класть в SYSVOL:** папка `SYSVOL` реплицируется между контроллерами домена через DFS-R и доступна на чтение всем машинам и пользователям домена (группа `Authenticated Users`). Это штатный механизм для распространения бинарников и конфигов, но **туда категорически нельзя помещать секреты**: API-ключи, пароли регистрации (`WAZUH_REGISTRATION_PASSWORD`), приватные ключи и `.pfx`-файлы. Всё, что попало в `SYSVOL`, считается публичным внутри домена.

---

## 3. Развёртывание Sysmon

### 3.1. Подготовка дистрибутива
Скачать архив `Sysmon.zip` (Sysinternals), распаковать и скопировать `Sysmon64.exe` в каталог скриптов домена:

    Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$env:TEMP\Sysmon.zip"
    Expand-Archive "$env:TEMP\Sysmon.zip" -DestinationPath "$env:TEMP\Sysmon" -Force
    Copy-Item "$env:TEMP\Sysmon\Sysmon64.exe" "C:\Windows\SYSVOL\sysvol\corp.local\scripts\Sysmon64.exe" -Force

<!-- ИСПРАВЛЕНО: возвращён корректный URL download.sysinternals.com (был ошибочный https://sysinternals.com) -->

### 3.2. Конфигурация (`sysmonconfig.xml`)
Используется открытая модульная конфигурация `olafhartong/sysmon-modular` (в нашем стенде — версия **13.34**), сохранённая как `sysmonconfig.xml`. Конфиг адаптирован под задачи стенда: оставлен узкий *include* по критичным событиям и добавлен *exclude*-блок, отсекающий штатный фоновый шум (браузеры, системные апдейтеры, мессенджеры), но сохраняющий видимость сетевых соединений на нестандартные порты (C2-активность).

Для **Tier 1 / Tier 0** используется отдельный файл `sysmonconfig-server.xml` на базе того же `sysmon-modular`, но с расширенным *include*:
* `ProcessAccess` для `lsass.exe` (детект Mimikatz / дампа LSASS);
* `NetworkConnect` для портов Kerberos (`88`), LDAP (`389`/`636`), SMB (`445`), DNS (`53`);
* `RegistryEvent` для ключей `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` и `...\SecurityProviders\WDigest`;
* `FileCreate` для `C:\Windows\NTDS\` и `C:\Windows\SYSVOL\`.

> [!NOTE]
> **Откуда взялась версия 13.34:** изначально использовался `SwiftOnSecurity/sysmon-config`, но из-за широких правил исключения терялась часть сетевых событий (`Event ID 3`). После анализа он был заменён на `sysmon-modular 13.34`. Практическое правило: при отсутствии ожидаемых событий в SIEM в первую очередь проверяйте реально загруженную версию конфига на клиенте через событие **Event ID 16** (*Sysmon config state changed*).

### 3.3. Скрипт `deploy_sysmon.bat`

    @echo off
    :: SRC — сетевой UNC-путь, так как скрипт стартует до маппинга сетевых дисков
    set "SRC=\\corp.local\SYSVOL\corp.local\scripts"

    :: Проверяем, установлена ли служба. Если да — обновляем только конфигурацию.
    sc query Sysmon64 >nul 2>&1
    if errorlevel 1 goto install

    "%SRC%\Sysmon64.exe" -accepteula -c "%SRC%\sysmonconfig.xml"
    goto end

    :install
    :: Первичная установка: регистрирует службу и драйвер сразу с нашей конфигурацией
    "%SRC%\Sysmon64.exe" -accepteula -i "%SRC%\sysmonconfig.xml"

    :end

Для удаления Sysmon (например, при выводе хоста из мониторинга):

    "%SRC%\Sysmon64.exe" -u

* `-i` — установить службу и драйвер с указанной конфигурацией;
* `-c` — применить обновлённый XML-конфиг к уже работающей службе;
* `-u` — удалить службу и драйвер Sysmon;
* `-accepteula` — обязательный флаг для неинтерактивного запуска (без него установка зависнет в ожидании принятия лицензионного соглашения).

### 3.4. Политика `C_Tier2_Workstations_Deploy_Sysmon`
1. Открыть `gpmc.msc` → `Company_OU → Tier2 → Workstations` → ПКМ → **Create a GPO in this domain, and Link it here…** → задать имя `C_Tier2_Workstations_Deploy_Sysmon`.
2. Нажать ПКМ по политике → **Edit…** → `Computer Configuration → Policies → Windows Settings → Scripts (Startup/Shutdown) → Startup` → **Add…** → указать строго сетевой UNC-путь:

       \\corp.local\SYSVOL\corp.local\scripts\deploy_sysmon.bat

3. Включить ожидание сети при загрузке ОС:
   `Computer Configuration → Policies → Administrative Templates → System → Logon → Always wait for the network at computer startup and logon` = **Enabled**.

> [!TIP]
> **Почему важен параметр «Always wait for the network»:** startup-скрипт запускается от имени `SYSTEM` в момент старта Windows и забирает файлы по сети с контроллера домена. Если сетевой стек к этому моменту ещё не инициализирован, путь `\\corp.local\...` окажется недоступен и скрипт завершится без установки. Данная политика заставляет ОС дождаться готовности сети перед запуском сценариев.

### 3.5. Политики для Tier 1 и Tier 0
Создаются аналогично § 3.4, но с отдельными именами и серверным конфигом:

| GPO | Привязка | Startup-скрипт | Конфиг |
| :--- | :--- | :--- | :--- |
| `C_Tier1_Servers_Deploy_Sysmon` | `Tier1\Servers` | `deploy_sysmon_server.bat` | `sysmonconfig-server.xml` |
| `C_Tier0_DC_Deploy_Sysmon` | `Domain Controllers` (OU) | `deploy_sysmon_server.bat` | `sysmonconfig-server.xml` |

Скрипт `deploy_sysmon_server.bat` идентичен `deploy_sysmon.bat`, но ссылается на файл `sysmonconfig-server.xml`:

    @echo off
    set "SRC=\\corp.local\SYSVOL\corp.local\scripts"

    sc query Sysmon64 >nul 2>&1
    if errorlevel 1 goto install

    "%SRC%\Sysmon64.exe" -accepteula -c "%SRC%\sysmonconfig-server.xml"
    goto end

    :install
    "%SRC%\Sysmon64.exe" -accepteula -i "%SRC%\sysmonconfig-server.xml"

    :end

<!-- ИСПРАВЛЕНО: добавлен текст deploy_sysmon_server.bat для воспроизводимости -->

### 3.6. Проверка на клиенте

    Get-Service Sysmon64                                              # Статус: Running
    Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
    Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" |
      Where-Object Id -eq 16 | Select-Object -First 1 TimeCreated, Message   # Проверка версии загруженного конфига

Проверка аудита создания процессов с аргументами командной строки:

    Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4688]]" -MaxEvents 5 |
      Select-Object TimeCreated, Message

---

## 4. Развёртывание Wazuh Agent

### 4.1. Выбор версии
Версия агента должна быть **равна или ниже** версии Wazuh Manager. Узнать актуальную версию менеджера на сервере `SIEM01`:

    sudo /var/ossec/bin/wazuh-control info

### 4.2. Загрузка дистрибутива (на `DC01`)

    Invoke-WebRequest `
      -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi" `
      -OutFile "C:\Windows\SYSVOL\sysvol\corp.local\scripts\wazuh-agent.msi"

*(Укажите версию, соответствующую выводу `wazuh-control info` на вашем сервере — в данном примере `4.14.10`).*

<!-- ИСПРАВЛЕНО: возвращён корректный URL packages.wazuh.com (был ошибочный https://wazuh.com) -->

### 4.3. Скрипт `install_wazuh.bat`

    @echo off
    :: Если исполняемый файл агента уже установлен — пропускаем повторную установку MSI
    if not exist "C:\Program Files (x86)\ossec-agent\wazuh-agent.exe" (
        msiexec.exe /i "\\corp.local\SYSVOL\corp.local\scripts\wazuh-agent.msi" /q /norestart WAZUH_MANAGER="192.168.2.210" WAZUH_REGISTRATION_SERVER="192.168.2.210"
    )

    :: Запуск службы агента (выполняется всегда — на случай, если служба остановлена)
    net start WazuhSvc >nul 2>&1

    :end

<!-- ИСПРАВЛЕНО: net start WazuhSvc теперь выполняется всегда, даже если агент уже установлен (был goto end, пропускавший запуск службы) -->

Параметры `WAZUH_MANAGER` и `WAZUH_REGISTRATION_SERVER` передаются напрямую как свойства MSI-установщика — агент автоматически прописывает их в `ossec.conf` и регистрируется на менеджере (`wazuh-authd`, в изолированном стенде работает без пароля) при первом старте без ручного редактирования файлов.

> [!WARNING]
> **Риск `wazuh-authd` без пароля:** в изолированном стенде регистрация агентов без пароля допустима, но в продакшене это позволяет любому хосту в сети зарегистрировать агента и отправлять логи на менеджер. Для продакшена включите `use_password` в `ossec.conf` менеджера (`<auth><use_password>yes</use_password></auth>`) и передавайте пароль через свойство `WAZUH_REGISTRATION_PASSWORD` из защищённого хранилища или `.env` (не через `SYSVOL`). Для этого адаптируйте скрипт: добавьте `WAZUH_REGISTRATION_PASSWORD="<PASSWORD>"` в строку `msiexec`.

### 4.4. Политика `C_Tier2_Workstations_Deploy_Wazuh`
Настраивается аналогично § 3.4: создаётся GPO `C_Tier2_Workstations_Deploy_Wazuh`, привязывается к `Tier2\Workstations`, в **Startup** добавляется путь:

    \\corp.local\SYSVOL\corp.local\scripts\install_wazuh.bat

> [!TIP]
> **Оптимизация обработки GPO:** откройте вкладку **Details** в свойствах обеих политик деплоя и установите **GPO Status** = `User configuration settings disabled`. Политики содержат только параметры компьютера; отключение пользовательской секции ускоряет применение GPO при входе сотрудников.

### 4.5. Политики для Tier 1 и Tier 0

| GPO | Привязка | Startup-скрипт |
| :--- | :--- | :--- |
| `C_Tier1_Servers_Deploy_Wazuh` | `Tier1\Servers` | `install_wazuh.bat` |
| `C_Tier0_DC_Deploy_Wazuh` | `Domain Controllers` (OU) | `install_wazuh.bat` |

Скрипт `install_wazuh.bat` используется тот же; отличие в том, что агенты Tier 1 / Tier 0 распределяются в **отдельные группы** Wazuh (`tier1`, `dc`) — см. § 5.1.

### 4.6. Проверка работы агента
**На клиенте (`CLIENT01`):**

    Get-Service WazuhSvc                                               # Статус: Running
    Get-Content "C:\Program Files (x86)\ossec-agent\ossec.conf" | Select-String "address"
    Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30  # Проверка подключения к 192.168.2.210

**На менеджере (`SIEM01`):**

    sudo /var/ossec/bin/agent_control -l       # Список зарегистрированных агентов и их статус

В веб-интерфейсе **Wazuh Dashboard** (`https://wazuh.corp.local`) → раздел **Agents** рабочая станция должна отображаться со статусом **Active**.

<!-- ИСПРАВЛЕНО: URL Wazuh Dashboard заменён на https://wazuh.corp.local (был https://corp.local) -->

---

## 5. Централизованный сбор логов (`agent.conf`)

Чтобы не изменять локальный `ossec.conf` на каждом хосте, перечень собираемых журналов задаётся централизованно на менеджере в конфигурации группы (`default`):

**Файл на `SIEM01`:** `/var/ossec/etc/shared/default/agent.conf`

    <agent_config>
      <!-- Журнал Sysmon -->
      <localfile>
        <location>Microsoft-Windows-Sysmon/Operational</location>
        <log_format>eventchannel</log_format>
      </localfile>

      <!-- Журнал безопасности Windows (входы, управление учётками, изменения в реестре) -->
      <localfile>
        <location>Security</location>
        <log_format>eventchannel</log_format>
      </localfile>

      <!-- PowerShell Script Block Logging (Event ID 4104) и Module Logging (4103) -->
      <localfile>
        <location>Microsoft-Windows-PowerShell/Operational</location>
        <log_format>eventchannel</log_format>
      </localfile>

      <!-- Системный журнал (ошибки служб, загрузка ОС) -->
      <localfile>
        <location>System</location>
        <log_format>eventchannel</log_format>
      </localfile>

      <!-- Журнал приложений -->
      <localfile>
        <location>Application</location>
        <log_format>eventchannel</log_format>
      </localfile>

      <!-- Windows Defender -->
      <localfile>
        <location>Microsoft-Windows-Windows Defender/Operational</location>
        <log_format>eventchannel</log_format>
      </localfile>
    </agent_config>

Менеджер автоматически доставляет этот файл всем агентам группы; на клиенте он сохраняется в `C:\Program Files (x86)\ossec-agent\shared\agent.conf`. Чтобы применить изменения без ожидания таймера синхронизации, можно перезапустить службу агента:

    Restart-Service WazuhSvc

В интерфейсе **Wazuh Dashboard → Threat Hunting** поток событий Sysmon удобно фильтровать по запросу `rule.groups: sysmon`.

### 5.1. Группы агентов для Tier 1 и Tier 0

Для Tier 1 и Tier 0 создаются **отдельные группы агентов** на менеджере (`SIEM01`), чтобы не смешивать потоки событий с рабочими станциями:

| Группа | Хосты | Файл конфигурации | Дополнительные каналы |
| :--- | :--- | :--- | :--- |
| `default` | `Tier2\Workstations` | `/var/ossec/etc/shared/default/agent.conf` | Sysmon, Security, PowerShell, System, Application, Defender |
| `tier1` | `Tier1\Servers` | `/var/ossec/etc/shared/tier1/agent.conf` | То же + серверные журналы ролей и приложений |
| `dc` | `Domain Controllers` (Tier 0) | `/var/ossec/etc/shared/dc/agent.conf` | То же + `Security`, `System`, `Directory Service`, `DNS Server`, `File Replication Service`, `Microsoft-Windows-Kerberos/Operational` |

<!-- ИСПРАВЛЕНО: в группу dc добавлены Security и System (без них 4768/4769 и ошибки AD DS/DNS/Netlogon не собираются) -->

**Создание групп** (выполняется заранее на менеджере):

    sudo /var/ossec/bin/agent_groups -a -g tier1
    sudo /var/ossec/bin/agent_groups -a -g dc

<!-- ИСПРАВЛЕНО: добавлена команда создания групп -->

**Назначение агента в группу** выполняется на менеджере:

    sudo /var/ossec/bin/agent_groups -a -i <AGENT_ID> -g tier1
    sudo /var/ossec/bin/agent_groups -a -i <AGENT_ID> -g dc

Либо через **Wazuh Dashboard → Agents → выбрать агент → Groups → Add group**.

**Пример `agent.conf` для группы `dc`:**

    <agent_config>
      <localfile>
        <location>Security</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>System</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>Directory Service</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>DNS Server</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>File Replication Service</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>Microsoft-Windows-Kerberos/Operational</location>
        <log_format>eventchannel</log_format>
      </localfile>
    </agent_config>

> [!NOTE]
> **Канал `Microsoft-Windows-Kerberos/Operational`** по умолчанию может быть отключён. Для сбора событий включите его на контроллерах домена:
> ```
> wevtutil sl Microsoft-Windows-Kerberos/Operational /e:true
> ```
> Это можно сделать через GPO Startup Script или вручную на DC.

<!-- ИСПРАВЛЕНО: добавлено примечание о включении канала Kerberos/Operational -->

**Пример `agent.conf` для группы `tier1`:**

    <agent_config>
      <localfile>
        <location>Security</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>System</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>Application</location>
        <log_format>eventchannel</log_format>
      </localfile>
      <localfile>
        <location>Microsoft-Windows-Windows Defender/Operational</location>
        <log_format>eventchannel</log_format>
      </localfile>
    </agent_config>

<!-- ИСПРАВЛЕНО: добавлен пример agent.conf для tier1 -->

> [!NOTE]
> **Self-monitoring `SIEM01`:** отдельный пакет `wazuh-agent` на сервер с Wazuh Manager не устанавливается (во избежание конфликта каталогов `/var/ossec`). Сам менеджер по умолчанию работает как локальный узел мониторинга (`Agent ID 000`) и анализирует системные журналы `SIEM01` (`/var/log/auth.log`, `/var/log/syslog` и внутренние логи Wazuh) через собственный `/var/ossec/etc/ossec.conf`. Для сбора этих журналов добавьте в `/var/ossec/etc/ossec.conf` менеджера:

    <localfile>
      <log_format>syslog</log_format>
      <location>/var/log/auth.log</location>
    </localfile>
    <localfile>
      <log_format>syslog</log_format>
      <location>/var/log/syslog</location>
    </localfile>

<!-- ИСПРАВЛЕНО: добавлен пример localfile для self-monitoring SIEM01 -->

---

## 6. Порядок применения и диагностика

> [!WARNING]
> **Startup-скрипты срабатывают только при загрузке ОС:** команда `gpupdate /force` обновляет кэш политик на клиенте, но **не запускает** сценарии автозагрузки — они исполняются исключительно в момент старта системы. Полный цикл применения: `gpupdate /force` → перезагрузка ВМ.

**Чек-лист диагностики, если агент не появился в SIEM:**

1. Выполнить `gpresult /h C:\gpo-report.html` и убедиться, что политики `C_Tier2_Workstations_Deploy_*` попали в список применённых (*Applied GPOs*).
2. Проверить журнал **Event ID 16** (для Sysmon) или `C:\Program Files (x86)\ossec-agent\ossec.log` (для агента Wazuh).
3. Проверить сетевую доступность `\\corp.local\SYSVOL\...`, разрешение DNS-имени `corp.local` и синхронизацию времени между `CLIENT01`, `DC01` и `SIEM01`.
4. Проверить права на `SYSVOL\scripts` (доступ на чтение для `Authenticated Users`):

       icacls \\corp.local\SYSVOL\corp.local\scripts

5. Проверить, что события `Event ID 4688` (с командной строкой) и `Event ID 4104` (PowerShell) действительно генерируются на клиенте:

       Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4688]]" -MaxEvents 5 |
         Select-Object TimeCreated, Message
       Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath "*[System[EventID=4104]]" -MaxEvents 5 |
         Select-Object TimeCreated, Message

6. Только после подтверждения доставки событий на `SIEM01` переходить к проверке правил декодирования и корреляции в Wazuh.

---

## 7. Ключевые выводы

* **Startup-скрипты GPO + SYSVOL** позволяют развернуть агенты мониторинга на весь парк машин за считанные минуты от имени `SYSTEM` ещё до входа пользователей. Ручная установка на десятки и сотни хостов в корпоративной среде не применяется.
* **`SYSVOL` — это точка доставки, а не хранилище секретов:** всё содержимое каталога доступно на чтение любому аутентифицированному пользователю или компьютеру домена.
* **Скрипты из `SYSVOL` исполняются с правами локального администратора (`SYSTEM`):** права на запись в папку `scripts` должны быть строго ограничены администраторами соответствующего уровня, а сами сценарии должны проходить ревью как полноценный код.
* **Tier 1 и Tier 0 мониторятся отдельными GPO и отдельными группами Wazuh** (`tier1`, `dc`) с расширенными конфигами Sysmon и `agent.conf` — это обеспечивает сквозной мониторинг всей инфраструктуры без смешивания потоков.

---

## Связанные документы
* [`01-ad-ds-dns.md`](01-ad-ds-dns.md) — AD DS, DNS, структура OU и базовые GPO
* [`02-ad-tiering-hardening.md`](02-ad-tiering-hardening.md) — Tiering Model, делегирование прав, PSO и харденинг
* [`03-pki-adcs-wac-backup.md`](03-pki-adcs-wac-backup.md) — PKI (AD CS), Windows Admin Center и резервное копирование
* [`05-ubuntu-hardening.md`](05-ubuntu-hardening.md) — харденинг Ubuntu-хостов (`SIEM01`)

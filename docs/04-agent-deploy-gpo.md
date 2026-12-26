# Centralized Deployment of Sysmon and Wazuh Agent via GPO

> [!NOTE] Что делаем и зачем
> Мониторинг бесполезен там, где агента нет. Ставить Sysmon и Wazuh Agent руками на каждую машину — путь в никуда: одна переустановка, и половина парка «слепая». Поэтому оба агента разворачиваются **централизованно через групповые политики**, дистрибутивы при этом лежат в системной папке домена **SYSVOL** — без дополнительных SMB-шар.

Идея в трёх строках:

| Слой | Где лежит | Чем запускается |
|---|---|---|
| Аудит событий (лог) | GPO | `C_Workstations_Audit` |
| Sysmon | `SYSVOL\...\scripts` | Startup-скрипт политики `C_Workstations_Deploy_Sysmon` |
| Wazuh Agent | `SYSVOL\...\scripts` | Startup-скрипт политики `C_Workstations_Deploy_Wazuh` |

Startup-скрипты уровня компьютера исполняются на этапе загрузки **до входа пользователя** и от имени `SYSTEM` (у него права локального администратора) — значит, работают и на машинах, куда ещё никто не логинился.

---

## 1. Предусловие: политика аудита

Без включённого аудита Sysmon и агент будут собирать меньше, чем могли бы. В политике **`C_Workstations_Audit`**:

* `Computer Configuration` → `Policies` → `Windows Settings` → `Security Settings` → `Advanced Audit Policy Configuration` → `Audit Policies` → **Logon/Logoff**: `Success, Failure`.
* `Computer Configuration` → `Policies` → `Administrative Templates` → `System` → `Audit Process Creation` → **Include command line in process creation events** = `Enabled`.

> [!IMPORTANT] Зачем командная строка
> Без command line в событиях создания процесса не видно, **что именно** запустил процесс. Это критично для детекта PowerShell-атак, Kerberoasting и lateral movement — командная строка в SIEM становится главным источником контекста.

---

## 2. SYSVOL как точка раздачи

Все артефакты кладём в системную папку скриптов домена на контроллере:

```text
C:\Windows\SYSVOL\sysvol\corp.local\scripts\
├── wazuh-agent.msi        # дистрибутив агента
├── install_wazuh.bat      # установка агента
├── Sysmon64.exe           # бинарь Sysmon (Sysinternals)
├── sysmonconfig.xml       # конфигурация Sysmon
└── deploy_sysmon.bat      # установка/обновление Sysmon
```

Клиенты видят это по UNC-пути:

```text
\\corp.local\SYSVOL\corp.local\scripts\
```

> [!WARNING] Что можно и нельзя класть в SYSVOL
> SYSVOL реплицируется между контроллерами через DFS-R и **читается всеми машинами домена** (группа `Authenticated Users`). Это нормально для бинарей и конфигов, но туда **нельзя** класть секреты: API-ключи, пароли, приватные ключи, PFX. Всё, что попало в SYSVOL, считай опубликованным в домене.

---

## 3. Развёртывание Sysmon

### 3.1. Дистрибутив

Скачать Sysmon (Sysinternals), распаковать и положить `Sysmon64.exe` в папку скриптов:

```powershell
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$env:TEMP\Sysmon.zip"
Expand-Archive "$env:TEMP\Sysmon.zip" -DestinationPath "$env:TEMP\Sysmon" -Force
Copy-Item "$env:TEMP\Sysmon\Sysmon64.exe" "C:\Windows\SYSVOL\sysvol\corp.local\scripts\Sysmon64.exe" -Force
```

### 3.2. Конфигурация

Используется открытая конфигурация **olafhartong/sysmon-modular** (в нашем стенде — версия `13.34`), сохранённая как `sysmonconfig.xml`. Это не «дефолт из коробки»: конфиг сознательно ужесточён под наш стенд — узкий include по образам/портам и exclude-блок, который гасит штатный шум (браузеры, апдейтеры, мессенджеры) и при этом **не закрывает слепую зону C2** — соединения тех же процессов на нестандартные порты остаются видимыми.

> [!NOTE] Откуда взялась версия 13.34
> Изначально стоял `SwiftOnSecurity/sysmon-config`, но у него слишком широкая сеть include/exclude — терялась часть сетевых событий. После тюнинга конфиг заменён на `sysmon-modular` `13.34`. Урок переносится в `docs/wazuh-internals.md`: при «тишине» канала сначала проверяй конфиг Sysmon (событие `EID16 Config state changed` показывает, какая версия реально загружена), а потом уже подозревай правила.

### 3.3. Скрипт `deploy_sysmon.bat`

```bat
@echo off
:: SRC - сетевой путь: скрипт может стартовать до маппинга диcков
set "SRC=\\corp.local\SYSVOL\corp.local\scripts"

:: Служба уже есть? Тогда только обновляем конфигурацию.
sc query Sysmon64 >nul 2>&1
if errorlevel 1 goto install

"%SRC%\Sysmon64.exe" -accepteula -c "%SRC%\sysmonconfig.xml"
goto end

:install
:: Первичная установка: создаёт службу и драйвер, сразу с нашей конфигурацией
"%SRC%\Sysmon64.exe" -accepteula -i "%SRC%\sysmonconfig.xml"

:end
```

* `-i` — установить службу/драйвер вместе с конфигом; `-c` — обновить только конфигурацию уже установленной службы;
* `-accepteula` обязателен для тихого запуска (иначе Sysmon ждёт подтверждения лицензии).

### 3.4. Политика `C_Workstations_Deploy_Sysmon`

1. `gpmc.msc` → OU `Company_UO` → `Computers` → **`Workstations`** → правый клик → *Create a GPO in this domain, and Link it here...* → имя `C_Workstations_Deploy_Sysmon`.
2. Правый клик по политике → **Edit...** → `Computer Configuration` → `Policies` → `Windows Settings` → **`Scripts (Startup/Shutdown)`** → **Startup** → **Add...** → **Browse...** → указать **строго UNC-путь**:
   ```text
   \\corp.local\SYSVOL\corp.local\scripts\deploy_sysmon.bat
   ```
3. `Computer Configuration` → `Policies` → `Administrative Templates` → `System` → `Logon` → **Always wait for the network at computer startup and logon** = `Enabled`.

> [!TIP] Почему «Always wait for the network»
> Startup-скрипт запускается от `SYSTEM` и тянет файлы по UNC с контроллера. Если сеть к моменту старта скрипта ещё не поднялась, `\\corp.local\...` не откроется и скрипт молча отработает впустую. Флаг заставляет машину дождаться готовности сети до запуска startup-скриптов.

### 3.5. Проверка

```powershell
Get-Service Sysmon64                                              # Running
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" |
  Where-Object Id -eq 16 | Select-Object -First 1 TimeCreated, Message   # какая конфигурация загружена
```

---

## 4. Развёртывание Wazuh Agent

### 4.1. Версия

Версия агента должна быть **равна или ниже** версии менеджера. Узнать версию менеджера на `SIEM01`:

```bash
sudo /var/ossec/bin/wazuh-control info
```

### 4.2. Дистрибутив

```powershell
Invoke-WebRequest `
  -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi" `
  -OutFile "C:\Windows\SYSVOL\sysvol\corp.local\scripts\wazuh-agent.msi"
```

Подставь ту версию, что выдал `wazuh-control info` (пример — `4.14.10`).

### 4.3. Скрипт `install_wazuh.bat`

```bat
@echo off
:: Если конфиг агента уже на месте — не переустанавливаем при каждой загрузке
if exist "C:\Program Files (x86)\ossec-agent\ossec.conf" goto end

:: Тихая установка: сразу прописываем адрес менеджера и сервер авторегистрации
msiexec.exe /i "\\corp.local\SYSVOL\corp.local\scripts\wazuh-agent.msi" /q WAZUH_MANAGER="192.168.2.210" WAZUH_REGISTRATION_SERVER="192.168.2.210"

:: Запуск службы агента
net start Wazuh

:end
```

Параметры MSI передаются как свойства установщика (`WAZUH_MANAGER`, `WAZUH_REGISTRATION_SERVER`) — поэтому агент при первой же установке знает, куда идти; дополнительная правка `ossec.conf` руками не требуется.

### 4.4. Политика `C_Workstations_Deploy_Wazuh`

Делается симметрично §3.4: Startup → `\\corp.local\SYSVOL\corp.local\scripts\install_wazuh.bat`.

> [!TIP] Оптимизация: отключить User-часть политики
> В политике → вкладка **Details** → `GPO Status` = **User configuration settings disabled**. Политика чисто компьютерная; отключение User-части ускоряет обработку GPO на клиентах.

### 4.5. Проверка

На клиенте:

```powershell
Get-Service Wazuh                                                  # Running
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.conf" | Select-String "manager"
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30  # видно коннект к 192.168.2.210
```

На менеджере:

```bash
sudo /var/ossec/bin/agent_control -l       # список агентов и их статус
```

В **Wazuh Dashboard** (`https://wazuh.corp.local`) → раздел **Agents**: машина должна появиться со статусом **Active**.

---

## 5. Централизованный сбор логов (agent.conf)

Чтобы не править `ossec.conf` на каждой машине, канал сбора задаётся на менеджере в **centralized configuration** — `agent.conf` группы. Для группы `default`:

`/var/ossec/etc/shared/default/agent.conf`

```xml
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
</agent_config>
```

Менеджер раздаёт этот файл агентам при очередном сеансе связи; на клиенте он оказывается в `C:\Program Files (x86)\ossec-agent\shared\agent.conf`. Форсировать применение можно рестартом службы агента:

```powershell
Restart-Service Wazuh
```

В Dashboard → **Threat Hunting** удобно фильтровать поток по `rule.groups: sysmon`.

---

## 6. Порядок применения и диагностика

> [!WARNING] Startup-скрипты срабатывают только при загрузке
> `gpupdate /force` обновляет политики, но **не** запускает startup-скрипты — они исполняются лишь в момент старта ОС. Полный цикл: `gpupdate /force` → **перезагрузка**.

Чек-лист диагностики, если агент не появился:

1. `gpresult /h C:\gpo-report.html` — попала ли политика `C_Workstations_Deploy_*` в применённые.
2. Событие `EID16` (Sysmon) / `ossec.log` (агент) — что реально произошло на клиенте.
3. Доступность `\\corp.local\SYSVOL\...` с клиента под `SYSTEM` при загрузке (сеть/DNS/время).
4. Только после этого — смотреть правила на стороне менеджера.

---

## 7. Ключевые выводы

* Startup-скрипты GPO + SYSVOL = установка парка за минуты от имени `SYSTEM`, до входа пользователя. Ручная установка на «100 машин» — дни работы; в корпоративной среде так не делают.
* SYSVOL — это точка доставки, а не хранилище секретов: всё в нём читаемо всем доменом.
* Скрипты из SYSVOL исполняются с локальными админ-правами — относиться к ними нужно как к коду, а не как к «текстовому файлу с командой».

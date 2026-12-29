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

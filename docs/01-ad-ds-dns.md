# Active Directory, DNS и базовые GPO

Документ описывает развёртывание базовой инфраструктуры стенда: контроллер домена, службы DNS, структуру подразделений с учётом модели уровней (**Tiering Model**) и базовые групповые политики безопасности и аудита.

> **Примечание:** все имена хостов, IP-адреса и учётные записи в репозитории являются вымышленными и относятся к изолированному лабораторному стенду (домен `corp.local`).

---

## Содержание
- [1. Сеть и подготовка сервера](#1-сеть-и-подготовка-сервера)
- [2. Установка роли AD DS и создание леса](#2-установка-роли-ad-ds-и-создание-леса)
- [3. Настройка DNS](#3-настройка-dns)
- [4. Структура подразделений (OU)](#4-структура-подразделений-ou)
- [5. Учётные записи домена](#5-учётные-записи-домена)
- [6. Ввод клиентской Windows 11 в домен](#6-ввод-клиентской-windows-11-в-домен)
- [7. Базовые групповые политики (GPO)](#7-базовые-групповые-политики-gpo)
- [8. Диагностика и проверка GPO](#8-диагностика-и-проверка-gpo)
- [9. Архитектурная изоляция SIEM](#9-архитектурная-изоляция-siem)

---

## 1. Сеть и подготовка сервера

Серверу задан статический IP-адрес, а разрешение DNS-имён замкнуто на собственный локальный интерфейс.

| Параметр | Значение |
| :--- | :--- |
| **IP address** | `192.168.2.200` |
| **Subnet mask** | `255.255.255.0` |
| **Default gateway** | `192.168.2.1` |
| **Preferred DNS server** | `192.168.2.200` |
| **Alternate DNS server** | `127.0.0.1` |

> [!IMPORTANT]
> В свойствах сетевого адаптера контроллера домена нельзя указывать внешние DNS-серверы (например, `8.8.8.8`). При кратковременном перезапуске службы DNS сам контроллер домена может отправить запрос во внешнюю сеть за внутренними SRV-записями, что нарушит репликацию и аутентификацию в домене. Внешнее разрешение имён настраивается исключительно через **Forwarders** в оснастке DNS.

**Путь настройки:** `Win + R` → `ncpa.cpl` → свойства адаптера → **IP Version 4 (TCP/IPv4)**.

---

## 2. Установка роли AD DS и создание леса

1. Открыть **Server Manager** → **Manage** → **Add Roles and Features**.
2. Выбрать роль **Active Directory Domain Services** (подтвердить установку сопутствующих компонентов **Add Features**) → **Install**.
3. Нажать на значок уведомления (жёлтый треугольник) в верхней панели Server Manager → **Promote this server to a domain controller**.
4. Выбрать **Add a new forest**, указать корневой домен: `corp.local`.
5. Задать пароль режима восстановления служб каталогов (**DSRM**; сохраняется локально в `.env`, в репозиторий не попадает), пройти **Prerequisites Check** → **Install**.
6. После автоматической перезагрузки выполнить вход под учётной записью `CORP\Administrator`.

| Параметр | Значение |
| :--- | :--- |
| **Домен (FQDN)** | `corp.local` |
| **NetBIOS-имя** | `CORP` |
| **Контроллер домена** | `DC01` (роли: `AD DS`, `DNS`; роль `AD CS` разворачивается на следующем этапе) |

---

## 3. Настройка DNS

### 3.1. Пересылка запросов (Forwarders)
Открыть **Tools** → **DNS** → ПКМ по имени сервера `DC01` → **Properties** → вкладка **Forwarders** → **Edit**:
* локальный шлюз: `192.168.2.1` *(если шлюз выполняет роль DNS-форвардера)*;
* публичный DNS-сервер: `8.8.8.8`.

### 3.2. Зона обратного просмотра (Reverse Lookup Zone)
В оснастке DNS нажать ПКМ по **Reverse Lookup Zones** → **New Zone…**:
* **Zone Type:** `Primary zone` *(интегрированная в Active Directory)*;
* **Scope:** `To all DNS servers running on domain controllers in this domain: corp.local`;
* **Reverse Lookup Zone Name:** `IPv4 Reverse Lookup Zone`;
* **Network ID:** `192.168.2` *(создаётся зона `2.168.192.in-addr.arpa`)*;
* **Dynamic Update:** `Allow only secure dynamic updates` *(PTR-записи клиентов создаются автоматически после ввода в домен)*.

---

## 4. Структура подразделений (OU)

Использована архитектура, разделяющая объекты по уровням доверия (**Tiering Model**) и функциональному назначению для прозрачного применения групповых политик *(имена без пробелов для удобства автоматизации и LDAP-запросов)*:

    corp.local
    └── Company_OU
        ├── Tier0
        │   └── Admins          <-- da.admin (Domain Admins)
        ├── Tier1
        │   ├── Admins          <-- srv.admin (G_Tier1_ServerAdmins)
        │   └── Servers         <-- рядовые серверы (WAC и др.)
        ├── Tier2
        │   ├── Admins          <-- helpdesk_admin (G_Tier2_HelpdeskAdmins)
        │   └── Workstations    <-- клиентские рабочие станции (Windows 11)
        ├── Staff_Dept          <-- рядовые сотрудники (staff_user)
        └── Groups              <-- доменные группы безопасности (Global / Security)

> [!NOTE]
> **Почему не используются стандартные папки `Computers` и `Users`?**
> В Active Directory они являются системными контейнерами (`container`), а не организационными подразделениями (`organizationalUnit`), поэтому к ним технически невозможно привязать GPO. Все новые компьютеры и пользователи после создания переносятся в целевые OU.

> [!TIP]
> **Перемещение защищённых OU:** по умолчанию на подразделениях включена защита от случайного удаления, которая также блокирует их перенос. Чтобы переместить OU: в `dsa.msc` включить **View** → **Advanced Features** → ПКМ по подразделению → **Properties** → вкладка **Object** → снять флаг **Protect object from accidental deletion**. После переноса защиту необходимо включить обратно.

---

## 5. Учётные записи домена

| Учётная запись | Расположение (OU) | Доменная группа (Security) | Уровень | Назначение |
| :--- | :--- | :--- | :---: | :--- |
| `da.admin` | `Tier0\Admins` | `Domain Admins` | **Tier 0** | Администрирование домена и критической инфраструктуры |
| `srv.admin` | `Tier1\Admins` | `G_Tier1_ServerAdmins` | **Tier 1** | Администрирование рядовых серверов |
| `helpdesk_admin` | `Tier2\Admins` | `G_Tier2_HelpdeskAdmins` | **Tier 2** | Обслуживание рабочих станций (через `Restricted Groups` в GPO) и сброс паролей |
| `staff_user` | `Staff_Dept` | `Domain Users` | **User** | Рядовой пользователь |

> **Безопасность:** пароли учётных записей в репозитории не публикуются. Реальные значения хранятся в `.env` (исключён через `.gitignore`), а в документации используется плейсхолдер `<TEST_PASS>` из `.env.example`.

---

## 6. Ввод клиентской Windows 11 в домен

1. **Первичная настройка ОС:** при использовании редакции **Windows 11 Enterprise / LTSC** локальный администратор (`localadmin`) создаётся напрямую через меню *Sign-in options → Domain join instead*. *(При использовании свежих сборок Windows 11 Pro для обхода онлайн-аккаунта в OOBE нажать `Shift + F10` и выполнить `OOBE\BYPASSNRO`, после чего создать локальную учётную запись).*
2. **Настройка сети клиента (`ncpa.cpl` → TCP/IPv4):** задать статический IP из подсети `192.168.2.0/24` (например, `192.168.2.101`), шлюз `192.168.2.1` и **Preferred DNS server:** `192.168.2.200`. *Внешний DNS в свойствах адаптера клиента указывать нельзя — иначе сломаются поиск контроллера домена и применение GPO.*
3. **Присоединение к домену:** `Win + R` → `sysdm.cpl` → **Change** → **Domain:** `corp.local` → авторизация под учётной записью с правами ввода машин в домен → перезагрузка.
4. Переместить учётную запись компьютера из контейнера `Computers` в подразделение `Company_OU\Tier2\Workstations`.

> [!WARNING]
> **Вход обычного пользователя в Hyper-V:** режим **Enhanced Session** работает по протоколу RDP (Hyper-V Socket), куда рядовым пользователям без прав локального администратора вход по умолчанию запрещён. Для входа под `staff_user` необходимо в верхнем меню окна ВМ выбрать **View** и снять галочку **Enhanced Session** *(либо добавить пользователя в локальную группу `Remote Desktop Users` через GPO)*.

---

## 7. Базовые групповые политики (GPO)

Используется принцип гранулярности: **одна функциональная задача — одна политика**. Неиспользуемая секция политики (*User* или *Computer*) отключается на вкладке **Details** (*GPO Status*) для ускорения применения настроек.

| Имя GPO | Привязка (OU) | Отключено | Назначение |
| :--- | :--- | :---: | :--- |
| `C_Tier2_Workstations_Security` | `Tier2\Workstations` | User | Скрытие последнего логина; автоблокировка экрана 300 сек; запрет установки драйверов принтеров; запрет запуска с USB |
| `C_Tier2_Workstations_Audit` | `Tier2\Workstations` | User | Принудительный расширенный аудит; аудит входов и создания процессов с аргументами командной строки |
| `C_Tier2_Workstations_Block_SMB` | `Tier2\Workstations` | User | Отключение административных шар (`AutoShareWks = 0`); блокировка входящего TCP 445 |
| `U_Staff_Restrictions` | `Staff_Dept` | Computer | Запрет Панели управления и Параметров; запрет интерактивного `cmd.exe` и редактора реестра |

### Пути настроек в редакторе GPO

* **`C_Tier2_Workstations_Security`:**
  * *Скрыть имя последнего пользователя:* `Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → Security Options → Interactive logon: Don't display last signed-in` (**Enabled**).
  * *Автоблокировка экрана при простое:* там же → `Interactive logon: Machine inactivity limit` (**300** секунд).
  * *Запрет установки драйверов принтеров:* там же → `Devices: Prevent users from installing printer drivers` (**Enabled**).
  * *Запрет запуска исполняемых файлов с USB (частичная блокировка, чтение/запись разрешены):* `Computer Configuration → Policies → Administrative Templates → System → Removable Storage Access → Removable Disks: Deny execute access` (**Enabled**).

* **`C_Tier2_Workstations_Audit`:**
  * *Приоритет расширенного аудита над базовым (обязательно):* `Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → Security Options → Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings` (**Enabled**).
  * *Аудит входов:* `Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Logon/Logoff → Audit Logon` (**Success, Failure**).
  * *Аудит создания процессов:* `Advanced Audit Policy Configuration → Detailed Tracking → Audit Process Creation` (**Success**).
  * *Запись командной строки в события (Event ID 4688):* `Computer Configuration → Policies → Administrative Templates → System → Audit Process Creation → Include command line in process creation events` (**Enabled**).

* **`C_Tier2_Workstations_Block_SMB`:**
  * *Отключение административных шар (`C$`, `ADMIN$`):* `Computer Configuration → Preferences → Windows Settings → Registry` → создать параметр `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\AutoShareWks` (`REG_DWORD = 0`).
  * *Блокировка входящего SMB:* `Computer Configuration → Policies → Windows Settings → Security Settings → Windows Defender Firewall with Advanced Security → Inbound Rules` → блокировать **TCP 445**. *(Примечание: при включённой блокировке установка агентов мониторинга выполняется через GPO Startup Script / MSI, а не через push по `ADMIN$`)*

* **`U_Staff_Restrictions`:**
  * *Запрет Панели управления и Параметров:* `User Configuration → Policies → Administrative Templates → Control Panel → Prohibit access to Control Panel and PC settings` (**Enabled**).
  * *Запрет командной строки:* `User Configuration → Policies → Administrative Templates → System → Prevent access to the command prompt` (**Enabled**; опцию *Disable the command prompt script processing also?* оставить в **No**, чтобы не блокировать logon-скрипты).
  * *Запрет редактора реестра:* там же → `Prevent access to registry editing tools` (**Enabled**).

---

## 8. Диагностика и проверка GPO

| Задача | Команда / инструмент |
| :--- | :--- |
| Принудительно обновить политики на клиенте | `gpupdate /force` |
| Локальный отчёт о применённых политиках (работает при заблокированном `cmd.exe`) | `Win + R` → `rsop.msc` |
| Удалённый аудит с контроллера домена *(рекомендуемый способ)* | `gpmc.msc` → ПКМ **Group Policy Results** → **Group Policy Results Wizard…** |

---

## 9. Архитектурная изоляция SIEM

> [!IMPORTANT]
> Сервер мониторинга `SIEM01` (`192.168.2.210`) намеренно выведен из домена (`WORKGROUP`) и использует изолированные локальные учётные данные. В случае компрометации контроллера домена злоумышленник не сможет использовать привилегии `Domain Admin` для доступа к хранилищу логов и удаления следов инцидента.

---

## Связанные документы
* [`02-ad-tiering-hardening.md`](02-ad-tiering-hardening.md) — Tiering Model, делегирование прав, PSO и харденинг сетевых протоколов
* [`03-pki-adcs-wac-backup.md`](03-pki-adcs-wac-backup.md) — PKI (AD CS), Windows Admin Center и резервное копирование
* [`04-agent-deploy-gpo.md`](04-agent-deploy-gpo.md) — развёртывание Sysmon и агента Wazuh через GPO
* [`architecture.md`](architecture.md) — общая архитектура стенда


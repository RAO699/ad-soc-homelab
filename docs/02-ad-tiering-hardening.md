# Tiering Model, харденинг и делегирование прав в Active Directory

Документ описывает переход от базового администрирования домена к промышленным практикам информационной безопасности:
* строгая изоляция привилегированных учётных записей (**Tiering Model: Tier0 / Tier1 / Tier2**);
* отказоустойчивость при случайном удалении объектов (**AD Recycle Bin**);
* гранулярные парольные политики (**Fine-Grained Password Policy / PSO**);
* закрытие сетевых векторов атак (**Protocol Hardening**).

> **Предпосылки:** развёрнутый домен `corp.local` (см. [`01-ad-ds-dns.md`](01-ad-ds-dns.md)), контроллер домена `DC01` (`192.168.2.200`), рядовые серверы в OU `Tier1\Servers`, клиентские рабочие станции в OU `Tier2\Workstations`.

---

## Содержание
- [1. Корзина Active Directory (AD Recycle Bin)](#1-корзина-active-directory-ad-recycle-bin)
- [2. Административная модель уровней (Tiering Model)](#2-административная-модель-уровней-tiering-model)
- [3. Делегирование прав первой линии (Delegation of Control)](#3-делегирование-прав-первой-линии-delegation-of-control)
- [4. Парольные политики (Default Domain Policy + PSO)](#4-парольные-политики-default-domain-policy--pso)
- [5. Защита сетевых протоколов (Protocol Hardening)](#5-защита-сетевых-протоколов-protocol-hardening)
- [6. Проверка и аудит политик](#6-проверка-и-аудит-политик)
- [7. Архитектурные заметки](#7-архитектурные-заметки)

---

## 1. Корзина Active Directory (AD Recycle Bin)

Позволяет мгновенно восстанавливать случайно удалённые объекты (пользователей, группы, OU) с сохранением исходного **SID**, GUID и всех связанных атрибутов (включая членство в группах) в течение срока жизни удалённых объектов (*msDS-DeletedObjectLifetime*, по умолчанию **180 дней**) — в отличие от авторитетного восстановления (*authoritative restore*), требующего перезагрузки DC в режиме DSRM.

> [!IMPORTANT]
> Функция требует уровня функциональности леса (*Forest Functional Level*) не ниже **Windows Server 2008 R2** и **не может быть отключена** после активации.

**Способ 1. Графический интерфейс (`dsac.exe`):**
1. Открыть **Active Directory Administrative Center** (`dsac.exe`).
2. В левом дереве выбрать корень домена `corp (local)`.
3. В правой панели нажать **Tasks** → **Enable Recycle Bin…** → **OK**.
4. Обновить консоль (**Refresh**). В дереве появится системный контейнер `Deleted Objects`.

**Способ 2. PowerShell (для автоматизации):**

    Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target 'corp.local' -Confirm:$false

---

## 2. Административная модель уровней (Tiering Model)

> [!CAUTION]
> **Главное правило:** учётные записи более высокого уровня (например, **Tier 0** или **Tier 1**) никогда не должны аутентифицироваться на узлах более низкого уровня (**Tier 1** / **Tier 2**). При компрометации клиента или рядового сервера злоумышленник извлечёт учётные данные из памяти (LSASS / Pass-the-Hash / Overpass-the-Hash) и захватит весь домен.

### Шаг 1. Изоляция организационных подразделений (OU) и учётных записей

Вместо общего контейнера `IT_Dept` объекты разделены по уровням доверия (управление правами реализовано через доменные группы безопасности):

| Уровень | Расположение (OU) | Учётная запись | Доменная группа (Security) | Назначение и область действия |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `Tier0\Admins` | `da.admin` | `Domain Admins`, `Protected Users` | Администрирование контроллеров домена (`DC01`), PKI (AD CS), DNS/DHCP |
| **Tier 1** | `Tier1\Admins` | `srv.admin` | `G_Tier1_ServerAdmins` | Администрирование рядовых серверов приложений, БД, файловых серверов и WAC |
| **Tier 2** | `Tier2\Admins` | `helpdesk_admin` | `G_Tier2_HelpdeskAdmins` | Повседневное обслуживание рабочих станций пользователей |
| **User** | `Staff_Dept` | `staff_user` | `Domain Users` | Рядовой пользователь (без административных прав) |

### Шаг 2. Защита учётной записи Tier 0 (`da.admin`)

1. Добавить `da.admin` во встроенную группу **Protected Users** (отключает кэширование паролей, NTLM-аутентификацию, слабые шифры DES/RC4 и ограничивает срок жизни TGT-билета Kerberos до 4 часов).
2. В свойствах учётной записи `da.admin` (вкладка **Account**) включить флаг **Account is sensitive and cannot be delegated**.

> [!NOTE]
> **Особенности работы `Protected Users`:**
> * Учётная запись полностью теряет возможность аутентификации по **NTLM** (доступ к legacy-ресурсам без поддержки Kerberos будет заблокирован).
> * Тикеты **Kerberos TGT** выдаются строго на **4 часа без возможности автоматического продления** — при длительной админ-сессии потребуется повторный ввод учётных данных.
> * Флаг *Account is sensitive and cannot be delegated* защищает от классического Kerberos-делегирования, но не от *Resource-Based Constrained Delegation (RBCD)* (которое закрывается разграничением прав на объекты в AD).

### Шаг 3. Разграничение локальных прав и запрет входа между уровнями (GPO)

Для каждого уровня создаётся своя политика (на вкладке **Details** отключена секция *User configuration settings*):

1. **Настройка локальных администраторов (`Restricted Groups`):**
   * *Путь:* `Computer Configuration → Policies → Windows Settings → Security Settings → Restricted Groups` → **Add Group…** → `BUILTIN\Administrators`.
   * В политике `C_Tier1_Servers_Tiering` (привязана к `Tier1\Servers`): добавить в `BUILTIN\Administrators` **только** `CORP\G_Tier1_ServerAdmins` (исключая `Domain Admins`).
   * В политике `C_Tier2_Workstations_Tiering` (привязана к `Tier2\Workstations`): добавить в `BUILTIN\Administrators` **только** `CORP\G_Tier2_HelpdeskAdmins` (исключая `Domain Admins` и `G_Tier1_ServerAdmins`).

> [!WARNING]
> **Нюанс работы `Restricted Groups`:** этот механизм **полностью перезаписывает** состав локальной группы `Administrators`, удаляя из неё в том числе локального администратора (`localadmin`), созданного при установке Windows. При недоступности контроллера домена `DC01` войти на клиент с правами администратора станет невозможно. Для аварийного офлайн-доступа в продакшене рекомендуется либо включить локальную учётную запись администратора (управляемую через **Windows LAPS**) в список `Members`, либо использовать *Group Policy Preferences → Local Users and Groups* в режиме `Update`.

2. **Полный запрет аутентификации вышестоящих уровней (`User Rights Assignment`):**
   * *Путь:* `Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → User Rights Assignment`.
   * **На серверах Tier 1 (`C_Tier1_Servers_Tiering`):** запретить вход для `CORP\Domain Admins`, `CORP\Enterprise Admins` (защита от утечки Tier 0) и `CORP\G_Tier2_HelpdeskAdmins` (изоляция от Tier 2).
   * **На рабочих станциях Tier 2 (`C_Tier2_Workstations_Tiering`):** запретить вход для `CORP\Domain Admins`, `CORP\Enterprise Admins` и `CORP\G_Tier1_ServerAdmins`.
   * Для полного закрытия векторов входа добавляются **все пять** параметров запрета:
     * `Deny access to this computer from the network` *(блокирует SMB/Admin$, PsExec, WinRM)*;
     * `Deny log on as a batch job` *(блокирует планировщик задач)*;
     * `Deny log on as a service` *(блокирует запуск служб; предварительно убедиться, что ни одна служба не запущена от имени `Domain Admins`)*;
     * `Deny log on locally` *(блокирует локальный вход)*;
     * `Deny log on through Remote Desktop Services` *(блокирует RDP)*.

> **Результат:** даже при компрометации рабочей станции и краже хэша `helpdesk_admin` (или рядового сервера с хэшем `srv.admin`) злоумышленник не сможет продвинуться вверх по иерархии (*lateral movement* в Tier 1 и Tier 0 заблокирован).

---

## 3. Делегирование прав первой линии (Delegation of Control)

Передача рутинных задач техподдержке по принципу минимальных привилегий (только на уровень пользователей в `Staff_Dept`, без доступа к веткам `Tier0` и `Tier1`).

1. В оснастке `dsa.msc` нажать ПКМ по OU `Staff_Dept` → **Delegate Control…**.
2. Добавить группу `G_Tier2_HelpdeskAdmins`.
3. Выбрать только типовые задачи:
   * `Reset user passwords and force password change at next logon` *(сброс паролей)*;
   * `Read all user information` *(чтение атрибутов пользователей)*.

Сотрудники первой линии не имеют прав на создание учётных записей, изменение членства в группах и просмотр/изменение объектов в `Tier0` и `Tier1` (сброс пароля `da.admin` или `srv.admin` для них технически невозможен).

---

## 4. Парольные политики (Default Domain Policy + PSO)

### Стандарт для всех сотрудников
Настроено в `gpmc.msc` → **Default Domain Policy** → **Edit**:

* `Computer Configuration → Policies → Windows Settings → Security Settings → Account Policies → Password Policy`:
  * **Enforce password history:** `24` *(значение по умолчанию в AD)*
  * **Minimum password length:** `12`
  * **Password must meet complexity requirements:** `Enabled`
* `Account Policies → Account Lockout Policy`:
  * **Account lockout threshold:** `5` неверных попыток (блокировка на `30` минут)

### Строгая политика для администраторов (Fine-Grained Password Policy)
Настроено в `dsac.exe` → `corp (local)` → `System` → `Password Settings Container` → **New** → **Password Settings**:

* **Name:** `PSO_Admins_Strict`
* **Precedence:** `10` *(меньшее число означает более высокий приоритет; любая PSO перекрывает `Default Domain Policy`)*
* **Minimum password length:** `14`
* **Password must meet complexity requirements:** `Enabled`
* **Enforce password history:** `24`
* **Enforce account lockout policy:** `5` попыток / `30` минут
* **Directly Applies To:** группы `Domain Admins`, `G_Tier1_ServerAdmins`, `G_Tier2_HelpdeskAdmins`

| Политика | Кому применяется | Мин. длина | Блокировка | История паролей |
| :--- | :--- | :---: | :---: | :---: |
| **Default Domain Policy** | Все пользователи домена | 12 | 5 попыток / 30 мин | 24 |
| **PSO_Admins_Strict** | `Domain Admins`, `G_Tier1_ServerAdmins`, `G_Tier2_HelpdeskAdmins` | 14 | 5 попыток / 30 мин | 24 |

---

## 5. Защита сетевых протоколов (Protocol Hardening)

Настроено в политиках `C_Tier1_Servers_Security` и `C_Tier2_Workstations_Security`.

| Атака / уязвимость | Мера защиты | Путь в редакторе GPO / способ настройки |
| :--- | :--- | :--- |
| **Перехват хэшей (LLMNR)** | Отключение широковещательного LLMNR | `Computer Configuration → Policies → Administrative Templates → Network → DNS Client → Turn off multicast name resolution` (**Enabled**) |
| **Перехват хэшей (mDNS)** | Отключение Multicast DNS | В ветке `DNS Client` или через реестр: `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableMDNS` = `0` |
| **Перехват хэшей (NBT-NS)** | Отключение NetBIOS over TCP/IP | Через настройки DHCP-сервера (опция `001 Microsoft Disable Netbios Option` = `0x2`) или startup-скрипт |
| **Подмена трафика и SMB Relay** | Обязательная цифровая подпись SMB (клиент и сервер) | `Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → Security Options`:<br>• `Microsoft network client: Digitally sign communications (always)` (**Enabled**)<br>• `Microsoft network server: Digitally sign communications (always)` (**Enabled**) |

**Зачем:**
* Утилита **Responder** перехватывает запросы имён по **LLMNR**, **NBT-NS** и **mDNS**. Отключение всех трёх протоколов полностью закрывает вектор сбора NTLM-хэшей в локальном сегменте.
* Двусторонняя подпись SMB защищает как от подмены входящего трафика, так и от ретрансляции (**SMB Relay**) при обращении рабочей станции или сервера к поддельному ресурсу.

---

## 6. Проверка и аудит политик

| Задача | Команда / инструмент |
| :--- | :--- |
| Принудительно обновить политики на клиенте/сервере | `gpupdate /force` |
| Проверить результирующие политики на узле (без прав админа/`cmd.exe`) | `Win + R` → `rsop.msc` |
| Проверить эффективные права делегирования в AD | `dsa.msc` → Свойства OU / объекта → **Security** → **Advanced** → **Effective Access** |
| Удалённый аудит с контроллера домена | `gpmc.msc` → ПКМ **Group Policy Results** → **Group Policy Results Wizard…** |

---

## 7. Архитектурные заметки

* **Системные контейнеры `Computers` и `Users`:** это объекты класса `container`, а не `organizationalUnit` (OU), поэтому к ним технически невозможно привязать GPO. Все новые машины и пользователи должны перемещаться в целевые OU (`Tier1\Servers`, `Tier2\Workstations`, `Staff_Dept` и т. д.).
* **Изоляция SIEM:** сервер мониторинга `SIEM01` (`192.168.2.210`) намеренно выведен из домена (`WORKGROUP`) и использует отдельные локальные учётные данные — компрометация `DC01` не даёт злоумышленнику прав на удаление журналов безопасности.
* **Единое время (UTC):** все узлы инфраструктуры синхронизированы по NTP в часовом поясе **UTC**, что исключает расхождение временных меток при корреляции событий Windows и Linux в SIEM.

---

## Связанные документы
* [`01-ad-ds-dns.md`](01-ad-ds-dns.md) — развёртывание AD DS и DNS, базовая структура OU
* [`03-pki-adcs-wac-backup.md`](03-pki-adcs-wac-backup.md) — развёртывание PKI (AD CS), WAC и резервное копирование
* [`04-agent-deploy-gpo.md`](04-agent-deploy-gpo.md) — развёртывание Sysmon и агента Wazuh через GPO
* [`architecture.md`](architecture.md) — общая архитектура стенда



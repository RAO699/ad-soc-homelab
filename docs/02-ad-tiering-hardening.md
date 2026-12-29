# Tiering Model, харденинг и делегирование прав в Active Directory

Документ описывает переход от базового администрирования домена к промышленным практикам информационной безопасности:
* строгая изоляция привилегированных учётных записей (**Tiering Model**);
* отказоустойчивость при случайном удалении объектов (**AD Recycle Bin**);
* гранулярные парольные политики (**Fine-Grained Password Policy**);
* закрытие сетевых векторов атак (**Protocol Hardening**).

> **Предпосылки:** развёрнутый домен `corp.local` (см. [`01-ad-ds-dns.md`](01-ad-ds-dns.md)), контроллер домена `DC01` (`192.168.2.200`), клиентская рабочая станция в OU `Tier 2\Workstations`.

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

Позволяет мгновенно восстанавливать случайно удалённые объекты (пользователей, группы, OU) с сохранением исходного **SID**, GUID и всех атрибутов — в отличие от авторитетного восстановления (*authoritative restore*), требующего перезагрузки контроллера домена в режиме DSRM.

> [!IMPORTANT]
> Функция требует уровня функциональности леса (*Forest Functional Level*) не ниже **Windows Server 2008 R2** и **не может быть отключена** после активации.

1. Открыть **Active Directory Administrative Center** (`dsac.exe`).
2. В левом дереве выбрать корень домена `corp (local)`.
3. В правой панели нажать **Tasks** → **Enable Recycle Bin…** → **OK**.
4. Обновить консоль (**Refresh**). В дереве появится системный контейнер `Deleted Objects`.

---

## 2. Административная модель уровней (Tiering Model)

> [!CAUTION]
> **Главное правило:** учётные записи уровня **Tier 0** (`Domain Admins`) никогда не должны аутентифицироваться на рабочих станциях (**Tier 2**) и рядовых серверах (**Tier 1**). При компрометации клиента злоумышленник извлечёт учётные данные из памяти (LSASS / Pass-the-Hash / Overpass-the-Hash) и захватит весь домен.

### Шаг 1. Изоляция организационных подразделений (OU) и учётных записей

Вместо общего контейнера `IT_Dept` объекты разделены по уровням доверия:

| Уровень | Расположение (OU) | Учётная запись | Группы / роль | Назначение |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `Tier 0\Admins` | `da.admin` | `Domain Admins`, `Protected Users` | Администрирование контроллеров домена и критической инфраструктуры |
| **Tier 1** | `Tier 1\Admins` | `srv.admin` | `G_Tier1_ServerAdmins` | Администрирование рядовых серверов приложений, БД, файловых серверов и WAC |
| **Tier 2** | `Tier 2\Admins` | `helpdesk_admin` | Локальные администраторы ПК | Повседневное обслуживание рабочих станций |
| **User** | `Staff_Dept` | `staff_user` | `Domain Users` | Рядовой пользователь |

### Шаг 2. Защита учётной записи Tier 0 (`da.admin`)

1. Добавить `da.admin` во встроенную группу **Protected Users** (отключает кэширование паролей, NTLM-аутентификацию, слабые шифры DES/RC4 и ограничивает срок жизни TGT-билета Kerberos до 4 часов).
2. В свойствах учётной записи `da.admin` (вкладка **Account**) включить флаг **Account is sensitive and cannot be delegated**.

### Шаг 3. Локальные права и полный запрет входа для Tier 0 на рабочие станции

Создана политика `C_Tier2_Workstations_Tiering`, привязанная к OU `Tier 2\Workstations` (на вкладке **Details** отключена секция *User configuration settings*).

1. **Исключение `Domain Admins` и выдача прав Helpdesk на клиентах:**
   * **Путь:** `Computer Configuration → Policies → Windows Settings → Security Settings → Restricted Groups`
   * **Действие:** ПКМ → **Add Group…** → указать `BUILTIN\Administrators`.
   * В блок **Members of this group** добавить **только** `CORP\helpdesk_admin` (`Restricted Groups` перезаписывает состав группы и удаляет избыточные права `Domain Admins` на локальных ПК).

2. **Полный запрет аутентификации `Domain Admins` на рабочих станциях:**
   * **Путь:** `Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → User Rights Assignment`
   * Добавить группы `CORP\Domain Admins` и `CORP\Enterprise Admins` во все пять параметров запрета:
     * `Deny access to this computer from the network` *(блокирует SMB/Admin$, PsExec, WinRM)*;
     * `Deny log on as a batch job` *(блокирует планировщик задач)*;
     * `Deny log on as a service` *(блокирует запуск служб)*;
     * `Deny log on locally` *(блокирует локальный вход)*;
     * `Deny log on through Remote Desktop Services` *(блокирует RDP)*.

> **Результат:** даже при компрометации рабочей станции и краже хэша `helpdesk_admin` злоумышленник не сможет продвинуться выше уровня Tier 2 (*lateral movement* в Tier 0 заблокирован).

---

## 3. Делегирование прав первой линии (Delegation of Control)

Передача рутинных задач техподдержке по принципу минимальных привилегий (только на уровень пользователей, без доступа к веткам `Tier 0` и `Tier 1`).

1. В оснастке `dsa.msc` нажать ПКМ по OU `Staff_Dept` → **Delegate Control…**.
2. Добавить учётную запись `helpdesk_admin`.
3. Выбрать только типовые задачи:
   * `Reset user passwords and force password change at next logon` *(сброс паролей)*;
   * `Read all user information` *(чтение атрибутов пользователей)*.

`helpdesk_admin` не имеет прав на создание учётных записей, изменение членства в группах и просмотр/изменение объектов в `Tier 0`.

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
* **Precedence:** `10` *(перекрывает базовую политику домена)*
* **Minimum password length:** `14`
* **Enforce password history:** `24`
* **Enforce account lockout policy:** `5` попыток / `30` минут
* **Directly Applies To:** группа `Domain Admins`

| Политика | Кому применяется | Мин. длина | Блокировка | История паролей |
| :--- | :--- | :---: | :---: | :---: |
| **Default Domain Policy** | Все пользователи домена | 12 | 5 попыток / 30 мин | 24 |
| **PSO_Admins_Strict** | `Domain Admins` | 14 | 5 попыток / 30 мин | 24 |

---

## 5. Защита сетевых протоколов (Protocol Hardening)

Настроено в политике `C_Tier2_Workstations_Security` (привязана к `Tier 2\Workstations`).

| Атака / уязвимость | Мера защиты | Путь в редакторе GPO / способ настройки |
| :--- | :--- | :--- |
| **Перехват хэшей (LLMNR)** | Отключение широковещательного LLMNR | `Computer Configuration → Policies → Administrative Templates → Network → DNS Client → Turn off multicast name resolution` (**Enabled**) |
| **Перехват хэшей (mDNS)** | Отключение Multicast DNS | В ветке `DNS Client` или через реестр: `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableMDNS` = `0` |
| **Перехват хэшей (NBT-NS)** | Отключение NetBIOS over TCP/IP | Через настройки DHCP-сервера (опция `001 Microsoft Disable Netbios Option` = `0x2`) или startup-скрипт |
| **Подмена трафика и SMB Relay** | Обязательная цифровая подпись SMB (клиент и сервер) | `Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → Security Options`:<br>• `Microsoft network client: Digitally sign communications (always)` (**Enabled**)<br>• `Microsoft network server: Digitally sign communications (always)` (**Enabled**) |

**Зачем:**
* Утилита **Responder** перехватывает запросы имён по **LLMNR**, **NBT-NS** и **mDNS**. Отключение всех трёх протоколов полностью закрывает вектор сбора NTLM-хэшей в локальном сегменте.
* Двусторонняя подпись SMB защищает как от подмены входящего трафика, так и от ретрансляции (**SMB Relay**) при обращении рабочей станции к поддельному ресурсу.

---

## 6. Проверка и аудит политик

| Задача | Команда / инструмент |
| :--- | :--- |
| Принудительно обновить политики на клиенте | `gpupdate /force` |
| Проверить результирующие политики на клиенте (без прав админа/`cmd.exe`) | `Win + R` → `rsop.msc` |
| Проверить эффективные права делегирования в AD | `dsa.msc` → Свойства OU → **Security** → **Advanced** → **Effective Access** |
| Удалённый аудит с контроллера домена | `gpmc.msc` → ПКМ **Group Policy Results** → **Group Policy Results Wizard…** |

---

## 7. Архитектурные заметки

* **Системные контейнеры `Computers` и `Users`:** это объекты класса `container`, а не `organizationalUnit` (OU), поэтому к ним технически невозможно привязать GPO. Все новые машины и пользователи должны перемещаться в целевые OU (`Tier 2\Workstations`, `Staff_Dept` и т. д.).
* **Изоляция SIEM:** сервер мониторинга `SIEM01` (`192.168.2.210`) намеренно выведен из домена (`WORKGROUP`) и использует отдельные локальные учётные данные — компрометация `DC01` не даёт злоумышленнику прав на удаление журналов безопасности.
* **Единое время (UTC):** все узлы инфраструктуры синхронизированы по NTP в часовом поясе **UTC**, что исключает расхождение временных меток при корреляции событий Windows и Linux в SIEM.

---

## Связанные документы
* [`01-ad-ds-dns.md`](01-ad-ds-dns.md) — развёртывание AD DS и DNS, базовая структура OU

# Active Directory, DNS и базовые GPO

Документ описывает развёртывание базовой инфраструктуры стенда: контроллер
домена, службы DNS, структуру подразделений и базовые групповые политики.

Все имена хостов и учётные записи вымышленные (домен `corp.local`).

---

## 1. Сеть и подготовка сервера

Серверу задан статический IP-адрес, DNS замкнут на самого себя.

| Параметр | Значение |
|----------|----------|
| IP address | `192.168.2.200` |
| Subnet mask | `255.255.255.0` |
| Default gateway | `192.168.2.1` |
| Preferred DNS server | `127.0.0.1` |

> [!IMPORTANT]
> После настройки пересылки DNS внешний адрес (например, `8.8.8.8`) из свойств
> сетевой карты **удаляется** — иначе клиенты могут уйти мимо внутреннего DNS.

Настройка: `Win + R` → `ncpa.cpl` → свойства адаптера → `TCP/IPv4`.

---

## 2. Установка роли AD DS и создание леса

1. **Server Manager** → **Manage** → **Add Roles and Features**.
2. Выбрать **Active Directory Domain Services** (согласиться на *Add Features*) → **Install**.
3. Жёлтый флажок вверху Server Manager → **Promote this server to a domain controller**.
4. Выбрать **Add a new forest**, указать корневой домен: `corp.local`.
5. Задать пароль режима восстановления (**DSRM**), пройти *Prerequisites Check* → **Install**.
6. После перезагрузки вход выполняется под `CORP\Administrator`.

**Параметры домена:**

| Параметр | Значение |
|----------|----------|
| Домен | `corp.local` |
| NetBIOS | `CORP` |
| Контроллер домена | `DC01` (AD DS, DNS, AD CS) |

---

## 3. Доводка DNS

### 3.1. Пересылка (Forwarders)

`Tools` → `DNS` → ПКМ по имени сервера → **Properties** → вкладка **Forwarders** → **Edit**:

- адрес шлюза — `192.168.2.1`;
- публичный DNS — `8.8.8.8`.

### 3.2. Зона обратного просмотра (Reverse Lookup Zone)

ПКМ по **Reverse Lookup Zones** → **New Zone...**:

- **Primary zone** (интегрированная в AD);
- **IPv4 Reverse Lookup Zone**;
- *Network ID*: `192.168.2` → создаётся зона **`2.168.192.in-addr.arpa`**;
- только безопасные динамические обновления (**Allow only secure dynamic updates**).

---

## 4. Структура подразделений (OU)

Использована **раздельная функциональная модель**: компьютеры отделены от
пользователей, чтобы прозрачно применять разные GPO.

```text
corp.local
└── Company_OU
    ├── Computers
    │   ├── Servers
    │   └── Workstations  <-- клиентская Windows 11
    ├── Users
    │   ├── IT_Dept       <-- администраторы
    │   └── Staff_Dept    <-- рядовые сотрудники
    └── Groups
```

> [!NOTE]
> **Почему не используем системные папки `Computers` и `Users`.**
> Это контейнеры (*Containers*), а не подразделения (*OU*), и к ним
> **нельзя привязать GPO**. Поэтому машины после ввода в домен переносятся
> в созданные вручную OU (например, `Workstations`).

> [!TIP]
> **Перемещение защищённых OU.** По умолчанию на OU стоит защита от удаления,
> которая блокирует и перемещение. Снимается через
> **View → Advanced Features** → ПКМ по папке → **Properties** → вкладка **Object**
> → снять *Protect object from accidental deletion*. После переноса галочку вернуть.

---

## 5. Учётные записи домена

| Учётная запись | Расположение | Группы / роль | Назначение |
|----------------|--------------|---------------|------------|
| `da.admin` | `IT_Dept` | Domain Admins | администратор домена (Tier 0) |
| `helpdesk_admin` | `IT_Dept` | не входит в Domain Admins | обслуживание рабочих станций (Tier 2) |
| `staff_user` | `Staff_Dept` | Domain Users | рядовой пользователь |

Пароли учётных записей в репозитории не приводятся: при воспроизведении
используется значение-плейсхолдер `<TEST_PASS>` из `.env.example`.

---

## 6. Ввод клиентской Windows 11 в домен

1. **Обход требования онлайн-аккаунта при установке** (Windows 11 Enterprise LTSC):
   временно отключить сетевой адаптер ВМ в Hyper-V (*Not connected*), перезагрузить
   (`shutdown /r /t 0`), выбрать *«I don't have internet»* и создать локального
   `localadmin`. После входа вернуть сеть.
2. **Настройка DNS клиента:** `ncpa.cpl` → `TCP/IPv4` → *Preferred DNS server*: `192.168.2.200`.
3. **Присоединение к домену:** `Win + R` → `sysdm.cpl` → **Change** → **Domain** →
   `corp.local`, авторизация под привилегированной учётной записью → перезагрузка.

> [!WARNING]
> **Вход обычного пользователя в Hyper-V.** Режим *Enhanced Session* работает как
> RDP-сессия, куда рядовым пользователям вход запрещён. Для входа под `staff_user`
> нужно в меню окна ВМ выбрать **View** и снять галочку **Enhanced Session**.

---

## 7. Базовые групповые политики

Принцип — **гранулярность**: одна задача — одна политика. Неиспользуемая половина
политики отключается на вкладке **Details** (*GPO Status*) для ускорения загрузки.

| Политика | Привязка | Отключено | Что настраивает |
|----------|----------|-----------|-----------------|
| `C_Workstations_Security` | `Workstations` | User | скрытие последнего логина; автоблокировка 300 сек; запрет установки драйверов принтеров; запрет запуска с USB |
| `C_Workstations_Audit` | `Workstations` | User | аудит входов (Success, Failure); аудит создания процессов; командная строка в событиях |
| `C_Workstations_Block_SMB` | `Workstations` | User | отключение скрытых шар (`AutoShareWks` = 0); блокировка входящего TCP 445 |
| `U_Staff_Restrictions` | `Staff_Dept` | Computer | запрет Панели управления и Параметров; запрет `cmd.exe`; запрет редактора реестра |

### Пути настроек

- **Скрыть последний логин:** `Computer Configuration` → `Policies` → `Windows Settings` → `Security Settings` → `Local Policies` → `Security Options` → *Interactive logon: Don't display last signed-in* (**Enabled**).
- **Автоблокировка:** там же → *Interactive logon: Machine inactivity limit* (**300** сек).
- **Запрет драйверов принтеров:** там же → *Devices: Prevent users from installing printer drivers* (**Enabled**).
- **Запрет USB:** `Computer Configuration` → `Policies` → `Administrative Templates` → `System` → `Removable Storage Access` → *Removable Disks: Deny execute access* (**Enabled**).
- **Аудит входов:** `Advanced Audit Policy` → `Logon/Logoff` → *Audit Logon* (**Success, Failure**).
- **Аудит процессов:** `Advanced Audit Policy` → `Detailed Tracking` → *Audit Process Creation* (**Success**).
- **Командная строка в событиях:** `Administrative Templates` → `System` → `Audit Process Creation` → *Include command line in process creation events* (**Enabled**).
- **Отключение `C$`:** `Preferences` → `Windows Settings` → `Registry` → `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, параметр `AutoShareWks` (`REG_DWORD` = `0`).
- **Блокировка SMB:** `Security Settings` → `Windows Defender Firewall` → *Inbound Rules* → блокировать **TCP 445**.
- **Запрет Панели управления:** `User Configuration` → `Administrative Templates` → `Control Panel` → *Prohibit access to Control Panel and PC settings* (**Enabled**).
- **Запрет `cmd.exe`:** `User Configuration` → `Administrative Templates` → `System` → *Prevent access to the command prompt* (**Enabled**).
- **Запрет редактора реестра:** там же → *Prevent access to registry editing tools* (**Enabled**).

---

## 8. Диагностика GPO

Принудительное обновление политик на клиенте:

```cmd
gpupdate /force
```

- **Графический отчёт на клиенте** (работает даже при заблокированном `cmd.exe`):
  `Win + R` → `rsop.msc`.
- **Удалённый аудит с контроллера домена** (рекомендуемый способ):
  `gpmc.msc` → ПКМ по **Group Policy Results** → **Group Policy Results Wizard...**
  → выбрать клиентский ПК и пользователя.

---

## 9. Изоляция SIEM-системы

> [!IMPORTANT]
> Сервер мониторинга **`SIEM01`** (`192.168.2.210`) намеренно оставлен **вне домена**.
> В случае компрометации контроллера домена злоумышленник не сможет использовать
> права Domain Admin для доступа к SIEM и удаления логов инцидента.

---

## Связанные документы

- `02-ad-tiering-hardening.md` — Tiering Model, делегирование, PSO, hardening протоколов
- `03-pki-adcs-wac-backup.md` — PKI, AD CS, WAC, бэкапы
- `04-agent-deploy-gpo.md` — развёртывание Sysmon и агента Wazuh через GPO
- `architecture.md` — общая архитектура стенда

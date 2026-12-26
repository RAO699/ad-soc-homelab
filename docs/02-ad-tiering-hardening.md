# Tiering Model, харденинг и делегирование прав в AD

Документ описывает переход от «базового» администрирования домена к промышленным
практикам: защита привилегированных учётных записей (Tiering Model), отказоустойчивость
при удалении объектов, гранулярные парольные политики и закрытие сетевых уязвимостей.

**Предпосылки:** развёрнутый домен `corp.local` (см. [`01-ad-ds-dns.md`](01-ad-ds-dns.md)),
клиент в OU `Workstations`, контроллер домена `DC01` (`192.168.2.200`).

---

## 1. Корзина Active Directory (AD Recycle Bin)

Позволяет мгновенно восстанавливать случайно удалённые учётные записи и группы
с сохранением исходного **SID** и всех прав доступа — в отличие от авторитетного
восстановления (authoritative restore), которое сложнее и рискованнее.

1. Открыть **Active Directory Administrative Center** (`dsac.exe`).
2. В левом дереве выбрать корень домена `corp (local)`.
3. В правой панели *Tasks* → **Enable Recycle Bin…** → **OK**.
4. Обновить консоль (**Refresh**). В дереве появится системный контейнер **Deleted Objects**.

---

## 2. Административная модель уровней (Tiering Model)

> **Главное правило:** учётная запись **Domain Admin** (`da.admin`) никогда не должна
> использоваться для входа на обычные рабочие станции. При заражении клиента
> злоумышленник извлечёт хэш пароля администратора из памяти (Pass-the-Hash) и захватит
> весь домен.

### Шаг 1. Отдельный администратор рабочих станций

- В OU `IT_Dept` создана учётная запись **`helpdesk_admin`** — для повседневного
  обслуживания ПК.
- Учётка **не входит** в группу `Domain Admins`.

### Шаг 2. Локальные права и запрет входа для Domain Admins

Создана политика **`C_Workstations_LocalAdmins`**, привязанная к OU `Workstations`
(вкладка *Details* → *User configuration settings disabled*).

1. **Выдача прав локального администратора на клиентах:**
   - Путь: `Computer Configuration` → `Policies` → `Windows Settings` →
     `Security Settings` → **`Restricted Groups`**.
   - ПКМ → **Add Group…** → указать встроенную группу **`Administrators`**.
   - В блок *Members of this group* добавить **`CORP\Domain Admins`** и **`helpdesk_admin`**.
     *(Функция полностью перезаписывает локальную группу администраторов на ПК.)*
2. **Запрет интерактивного входа доменным админам на рабочие станции:**
   - Путь: `Computer Configuration` → `Policies` → `Windows Settings` →
     `Security Settings` → `Local Policies` → **`User Rights Assignment`**.
   - В параметры **Deny log on locally** и **Deny log on through Remote Desktop
     Services** добавить группу **`CORP\Domain Admins`**.

> **Зачем:** если злоумышленник украдёт хэш `helpdesk_admin` с рабочей станции, он не
> получит прав Domain Admin. Это ограничивает lateral movement.

---

## 3. Делегирование прав первой линии (Delegation of Control)

Передача рутинных задач техподдержке по принципу минимальных привилегий.

1. В `dsa.msc` ПКМ по OU **`Staff_Dept`** → **Delegate Control…**.
2. Добавить **`helpdesk_admin`**.
3. Отметить только типовые задачи:
   - *Reset user passwords and force password change at next logon* (сброс паролей);
   - *Read all user information* (чтение информации о пользователях).

`helpdesk_admin` **не может** создавать пользователей, менять группы или трогать OU `IT_Dept`.

---

## 4. Парольные политики (Default Domain Policy + PSO)

### Стандарт для всех сотрудников

Настроено в `gpmc.msc` → **Default Domain Policy** → *Edit*:

- `Computer Configuration` → `Policies` → `Windows Settings` → `Security Settings` →
  `Account Policies` → **`Password Policy`**:
  - *Minimum password length:* **12**;
  - *Password must meet complexity requirements:* **Enabled**.
- `Account Policies` → **`Account Lockout Policy`**:
  - *Account lockout threshold:* **5** попыток (блокировка на 30 минут).

### Строгая политика для администраторов (Fine-Grained Password Policy)

Настроено в `dsac.exe` → `corp (local)` → `System` → **Password Settings Container** →
*New → Password Settings*:

- **Name:** `PSO_Admins_Strict`
- **Precedence:** `10` (перекрывает базовую политику домена)
- **Minimum password length:** `14`
- **Enforce password history:** `24`
- **Enforce account lockout policy:** 5 попыток / 30 минут
- **Directly Applies To:** группа `Domain Admins`

| Политика | Кому | Мин. длина | Блокировка | История |
|---|---|---|---|---|
| Default Domain Policy | Все сотрудники | 12 | 5 попыток / 30 мин | — |
| `PSO_Admins_Strict` | `Domain Admins` | 14 | 5 попыток / 30 мин | 24 |

**Зачем:** администраторы — приоритетная цель; более строгая политика усложняет брутфорс
и переиспользование паролей.

---

## 5. Защита сетевых протоколов (Protocol Hardening)

Добавлено в политику **`C_Workstations_Security`** (привязана к `Workstations`).

| Атака / уязвимость | Мера защиты | Путь в редакторе GPO |
|---|---|---|
| **Перехват хэшей (Responder)** | Отключение широковещательного **LLMNR** | `Computer Configuration` → `Policies` → `Administrative Templates` → `Network` → **`DNS Client`** → *Turn off multicast name resolution* (**Enabled**) |
| **Подмена трафика (MitM)** | Обязательная цифровая подпись **SMB** | `Computer Configuration` → `Policies` → `Windows Settings` → `Security Settings` → `Local Policies` → **`Security Options`** → *Microsoft network server: Digitally sign communications (always)* (**Enabled**) |

**Зачем:**
- LLMNR позволяет злоумышленнику в той же сети отвечать на запросы имён и собирать
  NTLM-хэши (инструмент Responder).
- Обязательная подпись SMB защищает от подмены трафика и relay-атак.

---

## 6. Проверка политик

| Задача | Команда / путь |
|---|---|
| Принудительно применить политики на клиенте | `gpupdate /force` |
| Графический отчёт на клиенте (работает даже при заблокированном `cmd.exe`) | `Win + R` → `rsop.msc` |
| Удалённый аудит с контроллера домена (рекомендуется) | `gpmc.msc` → ПКМ **Group Policy Results** → **Group Policy Results Wizard…** → выбрать клиент и пользователя (`staff_user`) |

---

## 7. Архитектурные заметки

> **Почему системные папки `Computers` и `Users` не используются для хранения объектов?**
> Это системные контейнеры (*Containers*), а не подразделения (*OU*). К ним
> **невозможно привязать GPO**. Поэтому все машины после ввода в домен переносятся
> в созданные вручную OU (например, `Workstations`).

> **Изоляция SIEM.** Сервер мониторинга **SIEM01** (`192.168.2.210`) намеренно оставлен
> **вне домена**: компрометация `DC01` не даёт атакующему доступ к хранилищу логов
> и возможности замести следы.

> **Часовой пояс.** Все узлы настроены на **UTC** — иначе время событий в логах
> Windows и Linux не совпадёт и корреляция алертов в SIEM «поплывёт».
> См. [`architecture.md`](architecture.md).

---

## Связанные документы

- [`01-ad-ds-dns.md`](01-ad-ds-dns.md) — развёртывание AD DS и DNS, структура OU
- [`03-pki-adcs-wac-backup.md`](03-pki-adcs-wac-backup.md) — PKI, WAC, резервное копирование
- [`architecture.md`](architecture.md) — общая архитектура стенда

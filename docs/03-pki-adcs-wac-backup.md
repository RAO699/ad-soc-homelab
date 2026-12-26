# PKI (AD CS), веб-администрирование (WAC) и резервное копирование

Документ закрывает три задачи: централизованное веб-управление серверами,
развёртывание собственного центра сертификации и отказоустойчивость контроллера домена.

**Предпосылки:** домен `corp.local`, `DC01` (`192.168.2.200`), `SIEM01` (`192.168.2.210`).

---

## 1. Windows Admin Center (WAC)

### Установка и вход

1. Установлен дистрибутив **Windows Admin Center** (порт `6516`, при установке
   сгенерирован самоподписанный TLS-сертификат на 60 дней).
2. Панель доступна по адресу `https://localhost:6516` (если WAC установлен на хостовом
   ПК) или `https://192.168.2.200:6516` (если на сервере).
3. Учётные данные для входа:
   - при установке на хост вне домена — локальный администратор ПК (`.\Имя_Пользователя`);
   - внутрь панели добавлен сервер `192.168.2.200` с правами доменного администратора
     (`CORP\da.admin`).

### Веб-RDP (графический рабочий стол в браузере)

1. В левом меню WAC → **Remote Desktop**.
2. **Перейти к параметрам** → включить *Разрешить удалённые подключения к этому
   компьютеру* (либо `Server Manager` → *Local Server* → *Remote Desktop: Enabled*).

**Зачем WAC:** бесплатная альтернатива платным решениям для управления Windows-инфраструктурой;
удобен в малых средах и лабораториях.

---

## 2. Удаление и восстановление объектов

Корзина Active Directory включена ранее (см. [`02-ad-tiering-hardening.md`](02-ad-tiering-hardening.md#1-корзина-active-directory-ad-recycle-bin)).
Здесь — семантика работы с удалёнными объектами:

- **При удалении** учётная запись мгновенно переводится в `Disabled`, исключается из групп
  доступа и помещается в скрытый контейнер `Deleted Objects` на **180 дней**.
- **Восстановление:** `dsac.exe` → `corp (local)` → **Deleted Objects** → ПКМ по объекту →
  **Restore** (объект возвращается с исходным **SID** и всеми группами).

---

## 3. Резервное копирование контроллера домена

### Способ 1. «Горячая» копия базы AD через `ntdsutil` (IFM)

Файл `C:\Windows\NTDS\ntds.dit` постоянно заблокирован службой домена, поэтому скопировать
его проводником нельзя. Для консистентной копии используется механизм **IFM**
(*Install From Media*):

```powershell
ntdsutil "activate instance ntds" ifm "create full C:\AD_Backup" quit quit
```

**Результат:** в `C:\AD_Backup\Active Directory` появится дефрагментированная копия
`ntds.dit`, а в `registry` — ветки `SYSTEM` и `SECURITY`. Папку можно безопасно скопировать
на внешний носитель или сетевое хранилище.

> **Просмотр копии без остановки домена (DSAMain).** Снятую базу можно смонтировать
> как отдельный LDAP-сервер на произвольном порту:
> ```powershell
> dsamain -dbpath "C:\AD_Backup\Active Directory\ntds.dit" -ldapport 50000
> ```
> Подключение: `dsa.msc` → *Change Domain Controller* → `localhost:50000`.

### Способ 2. System State (полное аварийное восстановление)

1. Установить компонент: `Server Manager` → *Add Roles and Features* → *Features* →
   **Windows Server Backup**.
2. Создать бэкап на отдельный диск или сетевую папку:
   ```powershell
   wbadmin start systemstatebackup -backuptarget:E: -quiet
   ```
3. **Восстановление:** загрузиться в **DSRM** (*Directory Services Repair Mode*, `F8` при
   старте) под локальной учёткой `.\Administrator` с паролем DSRM → `Windows Server Backup`
   → **Recover…** → *System state*.

| Способ | Что копирует | Для чего |
|---|---|---|
| `ntdsutil` (IFM) | база AD + реестр (`SYSTEM`, `SECURITY`) | быстрый точечный бэкап / восстановление отдельных объектов |
| `wbadmin` (System State) | AD, `SYSVOL`, реестр, загрузочные файлы | полное аварийное восстановление DC |

> **Запрет на снапшоты DC в продакшене.** Откат контроллера домена из checkpoint/snapshot
> гипервизора при наличии второго DC строго запрещён — это вызывает ошибку репликации
> **USN Rollback** и остановку работы домена.

---

## 4. Развёртывание центра сертификации (AD CS)

1. `Server Manager` → **Add Roles and Features** → **Active Directory Certificate Services**.
2. В *Role Services* отметить **Certification Authority** и **Certification Authority Web
   Enrollment** (установится IIS).
3. Мастер *Configure Active Directory Certificate Services*:
   - **Setup Type:** `Enterprise CA`;
   - **CA Type:** `Root CA`;
   - **CA Name:** `corp-DC01-CA` (имя изменено с дефолтного: подчёркивания `_` заменены
     на дефис `-` во избежание проблем совместимости кодировок);
   - **Validity Period:** `10` лет.

> **Автоматическое доверие.** После настройки корневой сертификат `corp-DC01-CA`
> распространяется групповыми политиками в хранилище *Trusted Root Certification
> Authorities* всех машин домена `corp.local` — отдельная установка на каждом ПК не нужна.

---

## 5. Доверенный SSL-сертификат для Wazuh Dashboard

### Шаг 1. DNS-запись

В консоли DNS (`dnsmgmt.msc`) в прямой зоне `corp.local` создана A-запись
(и PTR в обратной зоне):

- **Имя:** `wazuh` → `wazuh.corp.local`
- **IP:** `192.168.2.210`

### Шаг 2. Генерация и подпись сертификата (на DC01)

Запрос с поддержкой **SAN** (*Subject Alternative Name*) — чтобы сертификат был валиден
и по DNS-имени, и по IP:

```powershell
mkdir C:\certs -Force
@"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=wazuh.corp.local"
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = TRUE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
RequestType = PKCS10

[Extensions]
2.5.29.17 = "{text}"
_continue_ = "dns=wazuh.corp.local&"
_continue_ = "ipaddress=192.168.2.210&"
"@ | Out-File -FilePath C:\certs\wazuh.inf -Encoding ascii

certreq -new C:\certs\wazuh.inf C:\certs\wazuh.req
certreq -submit -attrib "CertificateTemplate:WebServer" C:\certs\wazuh.req C:\certs\wazuh.cer
certreq -accept C:\certs\wazuh.cer
```

### Шаг 3. Экспорт PFX с закрытым ключом

1. `certlm.msc` → **Personal** → **Certificates**.
2. Сертификат `wazuh.corp.local` → ПКМ → **All Tasks** → **Export…**.
3. **Yes, export the private key** → формат **PFX** → пароль `<PFX_PASS>` →
   сохранить как `C:\certs\wazuh.pfx`.

> Пароль PFX — секрет. В репозиторий он не попадает: `*.pfx` и `*.pem` уже исключены
> в `.gitignore`, а реальное значение живёт в `.env` (см. `.env.example`).

### Шаг 4. Перенос на SIEM01 и замена сертификатов дашборда

```powershell
# с DC01 (Windows)
scp C:\certs\wazuh.pfx user@192.168.2.210:~/
```

```bash
# на SIEM01 (Ubuntu), пароль PFX запросится дважды
openssl pkcs12 -in ~/wazuh.pfx -nocerts -nodes  -out ~/wazuh-key.pem
openssl pkcs12 -in ~/wazuh.pfx -clcerts -nokeys -out ~/wazuh-cert.pem

# бэкап исходных сертификатов дашборда
sudo cp /etc/wazuh-dashboard/certs/wazuh-dashboard.pem     /etc/wazuh-dashboard/certs/wazuh-dashboard.pem.bak
sudo cp /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem.bak

# подмена на доверенные сертификаты
sudo cp ~/wazuh-cert.pem /etc/wazuh-dashboard/certs/wazuh-dashboard.pem
sudo cp ~/wazuh-key.pem  /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem
sudo chown wazuh-dashboard:wazuh-dashboard /etc/wazuh-dashboard/certs/wazuh-dashboard.pem
sudo chmod 400 /etc/wazuh-dashboard/certs/wazuh-dashboard.pem

sudo systemctl restart wazuh-dashboard
```

**Проверка:** с клиента `CLIENT01` открыть `https://wazuh.corp.local` — дашборд должен
открыться без предупреждений безопасности (доверенный сертификат).

---

## 6. Связанные документы

- [`01-ad-ds-dns.md`](01-ad-ds-dns.md) — AD DS, DNS, структура OU
- [`02-ad-tiering-hardening.md`](02-ad-tiering-hardening.md) — Tiering, PSO, харденинг
- [`05-ubuntu-hardening.md`](05-ubuntu-hardening.md) — харденинг Ubuntu-хостов (SIEM01)

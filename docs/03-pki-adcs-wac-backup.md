# PKI (AD CS), веб-администрирование (WAC) и резервное копирование

Документ закрывает три задачи: централизованное веб-управление серверами, развёртывание собственного центра сертификации и отказоустойчивость контроллера домена.

> **Предпосылки:** домен `corp.local`, контроллер домена `DC01` (`192.168.2.200`), сервер мониторинга `SIEM01` (`192.168.2.210`). Все имена хостов и учётные записи вымышленные.

---

## Содержание
- [1. Windows Admin Center (WAC)](#1-windows-admin-center-wac)
- [2. Удаление и восстановление объектов](#2-удаление-и-восстановление-объектов)
- [3. Резервное копирование контроллера домена](#3-резервное-копирование-контроллера-домена)
- [4. Развёртывание центра сертификации (AD CS)](#4-развёртывание-центра-сертификации-ad-cs)
- [5. Доверенный SSL-сертификат для Wazuh Dashboard](#5-доверенный-ssl-сертификат-для-wazuh-dashboard)
- [6. Связанные документы](#6-связанные-документы)

---

## 1. Windows Admin Center (WAC)

### Установка и вход
* Установлен дистрибутив **Windows Admin Center** (порт `6516`; при установке сгенерирован самоподписанный TLS-сертификат на 60 дней, после истечения срока его можно перевыпустить или заменить на доверенный от внутреннего AD CS).
* Адрес панели: `https://localhost:6516` (при установке на хостовом ПК) или `https://192.168.2.200:6516` (при установке на сервере).
* Учётные данные для входа:
  * при установке на хост вне домена — локальный администратор ПК (`.\Имя_Пользователя`);
  * внутрь панели добавлен сервер `192.168.2.200` с правами администратора домена (`CORP\da.admin`).

> [!WARNING]
> **Архитектурный компромисс стенда (Tiering Model):** в промышленной среде WAC не устанавливается непосредственно на контроллер домена (увеличивает поверхность атаки **Tier 0**) и не используется с учётной записью `da.admin` с хостового ПК (**Tier 2**). В продакшене WAC размещается на выделенном шлюзе управления (*Management Server*), а для серверов уровня Tier 1 используется учётная запись `srv.admin`.

### Веб-RDP (графический рабочий стол в браузере)
1. В левом меню WAC открыть **Remote Desktop**.
2. Перейти к параметрам и включить **Разрешить удалённые подключения к этому компьютеру** (альтернатива: **Server Manager** → **Local Server** → **Remote Desktop: Enabled**).

**Зачем WAC:** бесплатная альтернатива тяжёлым консолям для управления Windows-инфраструктурой; удобен в лабораториях и небольших средах.

---

## 2. Удаление и восстановление объектов

Корзина Active Directory включена ранее (см. [`02-ad-tiering-hardening.md`](02-ad-tiering-hardening.md)). Здесь — практическая семантика восстановления:

* При удалении объект скрывается из обычных представлений и перемещается в контейнер `Deleted Objects` на срок жизни надгробия (*msDS-DeletedObjectLifetime*, по умолчанию **180 дней**).
* **Восстановление через GUI:** `dsac.exe` → `corp (local)` → `Deleted Objects` → ПКМ по объекту → **Restore** (объект возвращается с исходным **SID**, атрибутами и членством в группах).
* **Восстановление через PowerShell:**

      Get-ADObject -Filter 'isDeleted -eq $true -and Name -like "*staff*"' -IncludeDeletedObjects | Restore-ADObject

---

## 3. Резервное копирование контроллера домена

### Способ 1. «Горячая» копия базы AD и SYSVOL через `ntdsutil` (IFM)
Файл `C:\Windows\NTDS\ntds.dit` постоянно заблокирован службой домена, поэтому копирование проводником не подходит. Для консистентного снимка используется механизм **IFM** (*Install From Media*) с флагом `sysvol`, чтобы вместе с базой сохранить групповые политики и скрипты:

    mkdir C:\AD_Backup -Force
    ntdsutil "activate instance ntds" ifm "create sysvol full C:\AD_Backup" quit quit

* **Результат:** в `C:\AD_Backup\Active Directory` появляется дефрагментированная копия `ntds.dit`, в `registry` — ветки `SYSTEM` и `SECURITY`, а в `SYSVOL` — дерево групповых политик и сценариев. Папку можно безопасно перенести на внешний носитель или сетевое хранилище.
* **Просмотр копии без остановки домена (`DSAMain`):**

      dsamain -dbpath "C:\AD_Backup\Active Directory\ntds.dit" -ldapport 50000

  Подключение: `dsa.msc` → **Change Domain Controller** → `localhost:50000`.

### Способ 2. System State (полное аварийное восстановление)
1. Установить компонент: **Server Manager** → **Add Roles and Features** → **Features** → **Windows Server Backup**.
2. Создать бэкап на отдельный локальный диск (не системный) или сетевой путь:

       wbadmin start systemstatebackup -backuptarget:E: -quiet

3. Восстановление: загрузиться в **DSRM** (*Directory Services Repair Mode*) под локальной учёткой `.\Administrator` с паролем DSRM → **Windows Server Backup** → **Recover…** → **System state**.

| Способ | Что копирует | Для чего |
| :--- | :--- | :--- |
| `ntdsutil` (IFM `sysvol full`) | База AD + реестр (`SYSTEM`, `SECURITY`) + `SYSVOL` | Быстрый точечный бэкап / аудит или выгрузка базы через `DSAMain` |
| `wbadmin` (System State) | AD, `SYSVOL`, реестр, загрузочные файлы | Полное аварийное восстановление контроллера домена |

> [!CAUTION]
> **Запрет на снапшоты DC в продакшене:** откат контроллера домена из checkpoint/snapshot гипервизора (особенно при наличии второго DC) строго запрещён — это вызывает ошибку репликации **USN Rollback** и разрушение целостности каталога.

---

## 4. Развёртывание центра сертификации (AD CS)

1. **Server Manager** → **Add Roles and Features** → **Active Directory Certificate Services**.
2. В **Role Services** отметить **Certification Authority** и **Certification Authority Web Enrollment** *(установится роль веб-сервера IIS; в продакшене Web Enrollment на DC отключают или выносят на отдельный сервер, чтобы не расширять поверхность атаки Tier 0)*.
3. Запустить мастер **Configure Active Directory Certificate Services**:
   * **Setup Type:** `Enterprise CA`;
   * **CA Type:** `Root CA`;
   * **CA Name:** `corp-DC01-CA` *(имя без подчёркивания `_` для избежания проблем совместимости)*;
   * **Validity Period:** `10 лет`.

> [!NOTE]
> **Автоматическое доверие в домене:** корневой сертификат `corp-DC01-CA` распространяется групповыми политиками в хранилище *Trusted Root Certification Authorities* машин домена `corp.local`. В рамках **Tiering Model** роль CA относится к **Tier 0**; в продакшене корневой CA следует держать офлайн.

---

## 5. Доверенный SSL-сертификат для Wazuh Dashboard

### Шаг 1. DNS-запись
В консоли DNS (`dnsmgmt.msc`) в прямой зоне `corp.local` создать `A`-запись (и при необходимости `PTR` в обратной зоне):
* **Имя:** `wazuh` → `wazuh.corp.local`
* **IP:** `192.168.2.210`

### Шаг 2. Генерация и подпись сертификата (на `DC01`)
Запрос с поддержкой **SAN** (*Subject Alternative Name*), чтобы сертификат проходил проверку и по DNS-имени, и по IP:

    mkdir C:\certs -Force
    @"
    [Version]
    Signature="$Windows NT$"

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

### Шаг 3. Экспорт PFX с закрытым ключом
1. Открыть `certlm.msc` → **Personal** → **Certificates**.
2. Найти сертификат `wazuh.corp.local` → ПКМ → **All Tasks** → **Export…**.
3. Выбрать **Yes, export the private key** → формат **PFX** → задать пароль `<PFX_PASS>` → сохранить как `C:\certs\wazuh.pfx`.

> **Безопасность:** пароль PFX — секрет. В репозиторий он не попадает: `*.pfx` и `*.pem` исключены в `.gitignore`, а реальное значение хранится в `.env` (см. `.env.example`).

### Шаг 4. Перенос на `SIEM01` и замена сертификатов дашборда

    # с DC01 (Windows)
    scp C:\certs\wazuh.pfx user@192.168.2.210:~/

    # на SIEM01 (Ubuntu) — пароль PFX запросится дважды
    openssl pkcs12 -in ~/wazuh.pfx -nocerts -nodes  -out ~/wazuh-key.pem
    openssl pkcs12 -in ~/wazuh.pfx -clcerts -nokeys -out ~/wazuh-cert.pem

    # бэкап исходных сертификатов дашборда
    sudo cp /etc/wazuh-dashboard/certs/wazuh-dashboard.pem     /etc/wazuh-dashboard/certs/wazuh-dashboard.pem.bak
    sudo cp /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem.bak

    # подмена на доверенные сертификаты и выдача прав
    sudo cp ~/wazuh-cert.pem /etc/wazuh-dashboard/certs/wazuh-dashboard.pem
    sudo cp ~/wazuh-key.pem  /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem
    sudo chown wazuh-dashboard:wazuh-dashboard /etc/wazuh-dashboard/certs/wazuh-dashboard.pem /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem
    sudo chmod 644 /etc/wazuh-dashboard/certs/wazuh-dashboard.pem
    sudo chmod 400 /etc/wazuh-dashboard/certs/wazuh-dashboard-key.pem

    sudo systemctl restart wazuh-dashboard

**Проверка:** с клиента `CLIENT01` открыть `https://corp.local` — дашборд должен открыться без предупреждений о недоверенном сертификате.

---

## 6. Связанные документы
* [`01-ad-ds-dns.md`](01-ad-ds-dns.md) — AD DS, DNS, структура OU и базовые GPO
* [`02-ad-tiering-hardening.md`](02-ad-tiering-hardening.md) — Tiering Model, делегирование прав, PSO и харденинг
* [`04-agent-deploy-gpo.md`](04-agent-deploy-gpo.md) — развёртывание Sysmon и агента Wazuh через GPO
* [`05-ubuntu-hardening.md`](05-ubuntu-hardening.md) — харденинг Ubuntu-хостов (`SIEM01`)

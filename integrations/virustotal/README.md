# Интеграция VirusTotal — обогащение алертов Wazuh

> [!NOTE] Назначение
> Этап 6: научить стенд **сам ходить за контекстом** к внешнему источнику. Мы не заменяем детекты — мы дополняем срабатывание информацией, которой нет в телеметрии: «этот хеш уже видела антивирусная индустрия? этот IP — часть C2-инфраструктуры или CDN?»

## Что обогащаем и чем

| Наблюдаемое | Откуда берём | Куда идёт запрос |
|---|---|---|
| Хеш файла (`MD5/SHA1/SHA256`) | `win.eventdata.hashes` (Sysmon EID 1, 11, 13) | `GET /files/{hash}` |
| Публичный IPv4 | `win.eventdata.destinationIp` (алерты `100007`) | `GET /ip_addresses/{ip}` |

Приватные, loopback и IPv6-адреса **не отправляем** (VT по ним бесполезен, а квота тратится). Файлы **не загружаем** — только lookup по хешу.

## Как это работает

1. `wazuh-integratord` получает алерт, подходящий по `rule_id`, и вызывает `custom-vt-enrich`.
2. Скрипт достаёт наблюдаемые, проверяет **кэш**, затем **квоту**, и делает lookup в VT API v3.
3. Результат пишется JSON-строкой в `/var/ossec/logs/integrations/vt-enrich.log`.
4. (Шаг 4) Менеджер читает этот лог как `localfile` и правилом `100301` поднимает алерт по вердикту `malicious`.

## Контракт и границы

* **Код возврата всегда 0.** Ненулевой код integratord считает сбоем интеграции; любые ошибки (нет сети, 429, битый ключ) только логируются.
* **Ключ — в отдельном файле** `/var/ossec/etc/vt_api_key` (640 `root:wazuh`), не в `ossec.conf` и никогда — в репозитории (это ловит и CI из `.github/workflows/lint.yml`).
* **Нет ключа → `skip: no API key`** и выход 0: стенд продолжает работать, обогащение просто выключено.
* **Кэш и квота:** TTL по вердикту (malicious — 7 дней, clean — 12 часов), `DAILY_LIMIT=450`, `MIN_INTERVAL=16` с. Вместо ожидания скрипт **пропускает** запрос и пишет `throttled` — это сознательный компромисс: лучше потерять обогащение одного алерта, чем заблокировать integratord в шторме.
* **Бесплатный тариф VT:** 4 запроса/мин, 500/сутки. Для штормов — либо кэш, либо платный тариф, либо выборочный список `rule_id`.

## Зачем свой скрипт, а не стоковый `virustotal`

Стоковая интеграция требует питоновского модуля VT и не управляет квотой: на бесплатном тарифе поток алертов упирается в 429. Наш вариант управляем: выбираем, **что** обогащать, **сколько** наблюдаемых на алерт и **как часто** ходить к API.

## Установка

```bash
cd /var/ossec/integrations
sudo install -o root -g wazuh -m 750 custom-vt-enrich custom-vt-enrich.py   # файлы из репозитория
sudo install -o root -g wazuh -m 640 /dev/null /var/ossec/etc/vt_api_key
echo -n 'ТВОЙ_API_КЛЮЧ' | sudo tee /var/ossec/etc/vt_api_key >/dev/null    # ключ в репозиторий не кладём!
```

В `ossec.conf` на менеджере:

```xml
<integration>
  <name>custom-vt-enrich</name>
  <rule_id>100004,100005,100006,100007,100101,100102</rule_id>
  <alert_format>json</alert_format>
  <!-- api_key намеренно не указываем: ключ читается из /var/ossec/etc/vt_api_key.
       Если integratord ругается на обязательность поля — поставь <api_key>none</api_key>. -->
</integration>
```

Затем `sudo systemctl restart wazuh-manager`.

## Проверка

```bash
# 1. синтаксис
python3 -m py_compile custom-vt-enrich.py

# 2. ручной прогон на заведомо «грязном» хеше (EICAR, безопасный тестовый сэмпл)
cat >/tmp/vt_sample_alert.json <<'JSON'
{"rule":{"id":"100004","level":12},
 "data":{"win":{"eventdata":{"hashes":"SHA256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","destinationIp":"1.1.1.1"}}}}
JSON
python3 custom-vt-enrich.py /tmp/vt_sample_alert.json
tail -n 2 /var/ossec/logs/integrations/vt-enrich.log     # ждём event=vt_result, verdict=malicious

# 3. негативный прогон: второй запуск должен уйти в кэш (cached=true, 0 запросов к VT)
python3 custom-vt-enrich.py /tmp/vt_sample_alert.json

# 4. интеграция в бою
grep -n integratord /var/ossec/logs/ossec.log | tail -n 5
grep -c '"event": "vt_result"' /var/ossec/logs/integrations/vt-enrich.log
```

**Критерии приёмки:** EICAR → `verdict=malicious`, повторный прогон → `cached=true`; отсутствие ключа → `skip: no API key` и код возврата 0; приватный IP в алерте → VT-запроса нет.

## Ограничения и риски

| Риск | Что делаем |
|---|---|
| Утечка отпечатков за пределы стенда | Отправляем только хеши и публичные IP. Имена файлов, пути, имена пользователей наружу не уходят |
| `429` от VT при всплеске | Квота + пропуск запросов с записью `throttled`; алерты не теряем |
| Скрипт падает → ломает integratord | Все исключения перехвачены, код возврата всегда 0 |
| Ложный алерт `100301` на «серые» файлы | Вердикт `malicious` требует хотя бы одного детекта; для шумных хешей — исключающий список или повышение порога |
| Ключ в репозитории | Ключ живёт только на менеджере в `/var/ossec/etc/vt_api_key` |

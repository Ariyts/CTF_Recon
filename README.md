# ctfrecon — веб-оркестратор CTF-разведки поверх tmux

Автоматизация стандартной цепочки recon'а: masscan → nmap-ping → merge → nmap top/all-ports,
параллельно web-recon и service-recon, responder отдельным окном на весь CTF.
Каждая стадия живёт в своём tmux-окне на отдельном сокете `ctfrecon` — сканы переживают
рестарт веба и обрыв SSH. Веб-слой стримит логи, парсит артефакты и складывает находки в триаж.

## Что нового после слияния со вторым проектом

- **Профили пайплайна**: «Полный recon», «Только web», «Service recon v2 (внешний)», «Только SMB».
  Клик по профилю показывает модалку со стадиями и командами; «Применить» сохраняет новую версию пайплайна
  (история версий сохраняется). Экспорт/импорт пайплайна в JSON.
- **`scripts/service_recon_v2.py`** — thread-pool версия из второго проекта; запускается профилем `service_v2`
  для сравнения со встроенным раннером.
- **Подсветка логов** по типу строки (`crit/error/step/done/info`), быстрые фильтры «критичное / ошибки / шаги»,
  кнопка «↓ .log».
- **Стоп всего пайплайна** одной кнопкой; выключенные профилем стадии приглушены и помечены «выкл».
- **Сводка находок в шапке** (critical/high/medium/low/info) и `GET /api/projects/<id>/summary`.
- **Жёсткий таймаут** `timeout --kill-after=2` на каждую сервисную проверку; rc 124/137 помечается `[TIMEOUT]`
  и не даёт ложных срабатываний правилам.
- **`{guest_user}`** как плейсхолдер в сервисных проверках (раньше было зашито `qwe`).

## Скриншоты

| Обзор | Триаж |
|---|---|
| ![overview](docs/screenshot-overview.png) | ![triage](docs/screenshot-triage.png) |

| Пайплайн | Проверки |
|---|---|
| ![pipeline](docs/screenshot-pipeline.png) | ![checks](docs/screenshot-checks.png) |

## Требования

- Kali Linux (или любой Linux), root (`masscan`, `responder` требуют raw sockets)
- Python 3.8+ — **только stdlib**, ничего ставить через pip не нужно
- tmux: `apt install tmux`
- Опционально (отсутствующие проверки просто пропускаются с хинтом в логе):
  `masscan nmap responder netexec curl ldapsearch redis-tools postgresql-client
   nfs-common rpcbind samba-common-bin netcat-openbsd tnscmd10g`
  и ProjectDiscovery `httpx`, `nuclei`

## Запуск

```bash
cd ctfrecon
sudo python3 app.py            # http://127.0.0.1:8000
```

Только loopback — приложение осознанно разрешает менять команды из веба (это RCE by design
для root-процесса), поэтому наружу не выставляется.

Смотреть tmux напрямую:

```bash
tmux -L ctrecon ls
tmux -L ctrecon attach -t ctf-<проект>
```

## Что внутри

| Вкладка | Что даёт |
|---|---|
| Обзор | стадии пайплайна, статусы, живые логи, перезапуск каждой стадии |
| Триаж | находки по severity, команда + сырой вывод, статусы new/reviewed/ignored |
| Хосты | объединённый инвентарь (masscan ∪ nmap) с портами и сервисами |
| Web | живые URL, title/status/tech/favicon, скриншоты, бейдж legacy TLS |
| Loot | NTLMv2-хэши и cleartext-креды из responder |
| Проверки | редактор сервисных проверок: команда, regex-правила, «своё окно» |
| Пайплайн | стадии, команды, переменные (порты/top-ports/rate), версии, откат |
| Подсказки | ручные проверки (nmap http-default-accounts, nuclei default-login), отметка «сделано» |
| Файлы | просмотр всех артефактов проекта |

## Структура

```
ctfrecon/
├── app.py            # HTTP-сервер (stdlib) + API + отдача UI
├── orchestrator.py   # DAG стадий, синхронизация rc-файлов, парсинг
├── runner.py         # tmux, рендер команд, генерация runner-скриптов
├── parsers.py        # masscan/nmap/httpx/responder/сервисные выводы
├── pipelines.py      # дефолтный пайплайн и 27 сервисных проверок
├── store.py          # SQLite: проекты, версии пайплайна, находки, stage_state
├── static/index.html # весь UI (vanilla JS)
├── projects/<name>/  # артефакты: scope.txt, *_hosts.txt, *.xml, logs/, service/
└── start.sh          # запуск в фоне через nohup
```

## Как это работает

1. Создание проекта → tmux-сессия `ctf-<name>`, окна: `responder`, `masscan`, `nmap_ping`,
   затем `nmap_top`, `nmap_all`, `web`, `service`.
2. Каждая стадия = скрипт `run/<key>.sh`: команда + `tee` в `logs/<key>.log` + rc в `logs/<key>.rc`.
3. Статусы и находки определяются по файлам на диске, а не по памяти процесса:
   перезапуск веба ничего не теряет, «Восстановить» пересоздаёт упавшие окна.
4. Пользовательские правки пайплайна сохраняются версиями (SQLite + в `projects/<name>/pipeline.json`),
   применяются к следующим запускам/перезапускам стадий.

## Демо-режим (без root и тулзов)

```bash
python3 demo_seed.py     # создаёт проект demo с фейковыми артефактами
python3 app.py --demo    # запускает веб на :8000 без проверки root
```

UI покажет наполненные вкладки: стадии, 30+ находок, хосты, web-карточки, хэши.

## Исправления относительно bash-скриптов

1. Финальные nmap-стадии берут **merged** `all_live_hosts.txt` (в ручном флоу использовался только `live_nmap_hosts.txt`).
2. `--excludefile` применяется и к masscan, и к nmap-ping, и к nmap-стадиям.
3. `8443/8444/9443` помечаются `https://` (в `massscan_scan.sh` все, кроме 443, были `http://`).
4. Web-recon прогоняется за один запуск по `web_hosts_url.txt` **и** `admin_web_hosts_url.txt` (раньше — два ручных прогона).
5. RDP-модуль больше не ставит `NO_NLA_CREDSSP` на пустом/таймаутном выводе.
6. scope.txt / exclude_hosts.txt нормализуются (CRLF → LF, комментарии, пустые строки).
7. Default-creds (`nmap http-default-accounts`, `nuclei default-login`) по умолчанию не выполняются — печатаются хинтами и продублированы во вкладке «Подсказки».

## Важные оговорки

- Сервисные проверки ищут хосты в `<service>_hosts.txt` из masscan-сплита. Если masscan не нашёл порт сервиса —
  проверка для него не запускается (так же, как в оригинальном `service_recon.sh`). Хосты из nmap-стадий
  дополняют инвентарь, но не создают сервисных списков.
- `nmap_all` (`-p- -sC -sV`) запускается параллельно с `nmap_top` по умолчанию. На слабой VM — отключи
  `nmap_all` в «Пайплайне» (переключатель) или запусти его после просмотра top-портов.
- Перезапуск стадии = `respawn` окна; полный «↻ и дальше» перезапускает стадию и сбрасывает все зависимые.
- Редактор сервисной проверки: кнопка «▶ окно» гоняет её отдельной tmux-стадией на текущих списках хостов
  (`chk_<key>`); результат собирается в триаж кнопкой на вкладке или автоматически при следующем `service`-прогоне.

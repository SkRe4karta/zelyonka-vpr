# Коммиты zelenoglasska 1.0.2

- cf087b5 — удаление временных копий после успешной проверки установщика.
- faf8953 — обновление и импорт подписок.
- 02f8754 — подменю трея, перелистывание и обновление статистики.
- a140b05 — измерения на большой подписке.
- 868a60f — сжатие образов VPS, сверка исходных файлов и сборка архива для SSH.
- bca19ff — организация исходников клиента и логики по разделам.
- 6f515be — общий комплект ядер для тестовых проектов и отчёт о затратах памяти.
- 4a7fb68 — версия клиента Windows 1.0.2.

## Коммиты zelenoglasska 1.0.1

- 9ab0b1a — частота VP8, очередь подтверждений, обработка готовых кадров и совместимость со службой 1.0.0.
- 612441c — сборка 1.0.1 для Windows x64.

## Коммиты zelenoglasska 1.0.0

- e16443c — защита UDP/443 и совместимость браузера при смене маршрутов.
- cf3d099 — ограничение очереди, равномерная передача VP8 и управление предыдущими ядрами.
- d9db0ac — проверка работы HTTPS через активный адаптер Телемоста.
- b3b8dc6 — отдельная вкладка olcRTC, настройка, трей и управление сервером.
- 2a4f137 — стандартный DNS Телемоста и импорт приглашений без режима разработчика.
- 820fff1 — версия 1.0.0 и руководство.

## Коммиты zelenoglasska 1.0.0-rc.5

- f7d7962 — изменения ядра olcRTC, воспроизводимая сборка и совместимость с установленными службами.
- f2211ab — DNS через TCP и выбор HTTPS в VP8.
- 2aa93f6 — адрес контрольной комнаты Jitsi в тесте.
- 6888133 — DNS через HTTPS для стандартного профиля Xray TUN в Телемосте.

## Архив выпусков

## Коммиты zelenoglasska 1.0.0-rc.4

- `91bf8f4` — проверка входной цепочки, создание и удаление правила для выделенного UDP-порта, контроль запуска службы.
- `72b6bf0` — версия RC4 и тесты формирования комплектов WireGuard и AmneziaWG с nftables и без него.

- 842641a — в окне установки указаны правила iptables и обнаруженная цепочка nftables.

## Архив 1.0.0-rc.3

Предыдущий выпуск — `v1.0.0-rc.2` на `dc9c1c8`. Текущая ветка — `feature/olcrtc-developer-mode`. Клиент собран из `b5dc677`. Следующий коммит содержит только документацию.

| Дата | Коммит | Автор | Изменение |
|---|---|---|---|
| 2026-12-23 | f7cde63 | SkRe4karta | Limit all olcRTC surfaces and startup paths to developer tools and offline demo |
| 2026-12-23 | b5dc677 | SkRe4karta | Exercise hidden meeting restores, developer navigation, tray and VPS visibility for RC3 |

## Коммиты zelenoglasska 1.0.0-rc.2

Предыдущий кандидат помечен локальным тегом `v1.0.0-rc.1` на `6968903`. Ниже перечислены последующие изменения до коммита с этим перечнем. Исходники Windows-клиента и служб в проверенном EXE соответствуют `242f1ca`. Следующие коммиты затрагивают только средства тестирования и документацию.

Ветки разработки — `feature/olcbox-client-server` и `release/zelenoglasska-1.0.0-rc.2`. Для проверки истории используйте `git log --reverse --oneline v1.0.0-rc.1..v1.0.0-rc.2`.

| Дата | Коммит | Автор | Изменение |
|---|---|---|---|
| 2026-12-23 | 04b2446 | SkRe4karta | Identify guest participants as zelenoglasska and retain the previous server image pin |
| 2026-12-23 | 4e29f79 | SkRe4karta | Use zelenoglasska throughout Windows UI, executable and RC2 packaging while preserving saved profiles |
| 2026-12-23 | df91c44 | SkRe4karta | Check the OAuth completion page against the current product name |
| 2026-12-23 | bb7caee | SkRe4karta | Keep ordinary olcRTC rooms online after process exits and tolerate short stats outages |
| 2026-12-23 | f3a0b5e | SkRe4karta | Read live meeting membership separately from the service and verify the owner of the stats socket |
| 2026-12-23 | 9c8eb39 | SkRe4karta | Add olcbox location import and sharing, Telemost VP8 and SEI tuning and a stable SOCKS startup check |
| 2026-12-23 | 4d059b1 | SkRe4karta | Verify recovered olcRTC data paths and distinguish HTTPS reachability from exit IP verification |
| 2026-12-23 | 242f1ca | SkRe4karta | Retry a failed rejoin within the configured budget and reject lossy olcbox batch exports |
| 2026-12-23 | 9d635af | SkRe4karta | Test cancellation during meeting startup and restore repeatable performance measurements |
| 2026-12-23 | 93980e2 | SkRe4karta | Resolve the renamed Windows client in the lab and verify its ZIP entry before a run |
| 2026-12-23 | cd6cd67 | SkRe4karta | Explain the two-sided Telemost setup, profile sharing and limits of the Windows candidate |
| 2026-12-23 | 1da7467 | SkRe4karta | Check that reinstalling refuses an unknown local file without touching it |
| 2026-12-23 | f029197 | SkRe4karta | Record the live and isolated RC2 checks, olcbox server design and three controlled benchmarks |

## Коммиты Zelyonka VPR 1.0.0-rc.1

Основа выпуска — тег `v0.2.5` на `fb8aad6`. Для сборки EXE использован `2071e81`. После него обновлены отчёты, отдельный тест блокировки записи параметров и обработка длинных путей установщиком. Исполняемый файл клиента и ядра остались теми же. Итоговый коммит содержит этот перечень и обозначен локальным тегом.

В таблице сохранены заголовки Git, авторство и даты. Порядок соответствует команде `git log --reverse --topo-order fb8aad6..v1.0.0-rc.1`. Включены слияния и три ранее созданных коммита адаптивного интерфейса.

| Дата | Коммит | Автор | Изменение |
|---|---|---|---|
| 2026-12-23 | `abd6ca5` | SkRe4karta | Fix olcRTC stats reader and upgrade the verified single-room meter on member changes |
| 2026-12-23 | `6fbffcd` | SkRe4karta | Use the full editor width and reflow VPS, access and routing controls on resize |
| 2026-12-23 | `643fcfe` | SkRe4karta | Check window coverage, card placement and unsaved form values during live WPF resizes |
| 2026-12-23 | `26a4598` | SkRe4karta | Document adaptive Windows layouts for the 0.2.5 beta |
| 2026-12-23 | `945d50c` | SkRe4karta | Integrate adaptive Windows editors while retaining the verified SSH flow and tray tests |
| 2026-12-23 | `1e83dca` | SkRe4karta | test(windows): isolate WPF diagnostics and run the Hysteria 2 exchange check |
| 2026-12-23 | `41a2b45` | SkRe4karta | build(windows): align 1.0.0 candidate identity, broker checks, launcher and metadata |
| 2026-12-23 | `1eb1d3d` | SkRe4karta | fix(vault): reject stale profile saves and preserve the previous backup on unchanged exits |
| 2026-12-23 | `2dba52d` | SkRe4karta | fix(session): reject malformed launches and stop the broker without blocking pipe writes |
| 2026-12-23 | `44a6748` | SkRe4karta | fix(tray): anchor to the notification event and recover missing coordinates from taskbar bounds |
| 2026-12-23 | `f399649` | SkRe4karta | test(ui): render synthetic WPF scenes at four DPI scales without window handles |
| 2026-12-23 | `2c26c54` | SkRe4karta | design(ui): strengthen keyboard focus, contrast and wrapping for Windows controls |
| 2026-12-23 | `7f85105` | SkRe4karta | perf(ui): share frozen vector paths across icons and themes |
| 2026-12-23 | `4b78c0e` | SkRe4karta | test(ui): guard contrast ratios, accessible labels, button wrapping and geometry reuse |
| 2026-12-23 | `7b70a37` | SkRe4karta | fix(ui): route protocol settings correctly and make narrow source lists navigable |
| 2026-12-23 | `0be716b` | SkRe4karta | test(ui): cover protocol settings, managed profile metadata and expired subscriptions |
| 2026-12-23 | `8e5b109` | SkRe4karta | fix(ui): retain connection failures without activating a hidden client or logging error details |
| 2026-12-23 | `568e891` | SkRe4karta | fix(ui): contain dialog focus, announce notifications and handle cancellation explicitly |
| 2026-12-23 | `ded34a8` | SkRe4karta | fix(ui): present actual tunnel stages, live proxy port and narrow connection metrics |
| 2026-12-23 | `f2957a3` | SkRe4karta | fix(accessibility): label wrapped editors and settings with their visible captions |
| 2026-12-23 | `327ddae` | SkRe4karta | test(ui): exercise connection states, privacy fields and all settings at four DPI scales |
| 2026-12-23 | `324e4d7` | SkRe4karta | Merge accessible desktop navigation, responsive controls and isolated UI tests |
| 2026-12-23 | `5b98ce0` | SkRe4karta | test(perf): measure offscreen WPF and authenticated Xray on loopback |
| 2026-12-23 | `b61b90d` | SkRe4karta | fix(transport): isolate console interrupts and track every local listener across reconnects |
| 2026-12-23 | `ad900d9` | SkRe4karta | perf(subscriptions): bound and wipe incremental reads and trim per-node allocations |
| 2026-12-23 | `9ddfa20` | SkRe4karta | perf(state): isolate editable profiles without cloning immutable payloads and index validation |
| 2026-12-23 | `fb658b9` | SkRe4karta | perf(ui): poll idle subscriptions less often and skip hidden adapter sampling |
| 2026-12-23 | `b02f50a` | SkRe4karta | test(perf): exercise feed boundaries and draft isolation and track live memory over long runs |
| 2026-12-23 | `b05dd92` | SkRe4karta | perf(probes): share direct ICMP per host and retire expired results |
| 2026-12-23 | `ad33552` | SkRe4karta | Integrate performance work on imports, snapshots, listener ownership and process shutdown |
| 2026-12-23 | `d1d8324` | SkRe4karta | build: include the performance runner and lock the renamed Windows dependency |
| 2026-12-23 | `9c5a69d` | SkRe4karta | test(network): verify HTTPS across 18 isolated transport configurations |
| 2026-12-23 | `df38ce9` | SkRe4karta | Integrate the isolated protocol matrix and pinned HTTPS peer |
| 2026-12-23 | `8a2ee94` | SkRe4karta | test(ui): verify bitmap pixels, sibling button separation and text bounds at each scale |
| 2026-12-23 | `5a5b9af` | SkRe4karta | Exercise layout bounds, rendered labels and visible controls in DPI test scenes |
| 2026-12-23 | `8a18d02` | SkRe4karta | deps: pin olcRTC 0.19 for both targets and preserve verified 0.18 service management |
| 2026-12-23 | `d4abc55` | SkRe4karta | fix(ui): show local adapter and proxy readiness accurately and cover unfinished setup |
| 2026-12-23 | `8e3d5d6` | SkRe4karta | test(ui): include adaptive VPS and user editors at desktop and minimum widths |
| 2026-12-23 | `42102a4` | SkRe4karta | Cover adaptive editor scenes across Windows scale factors |
| 2026-12-23 | `6cdbb8e` | SkRe4karta | test(network): reject incomplete matrix commands and report fixture errors cleanly |
| 2026-12-23 | `fc3c5cc` | SkRe4karta | test(olcrtc): run pinned in-memory transports and load tests on IPv4 loopback |
| 2026-12-23 | `a02733f` | SkRe4karta | test(olcrtc): include VP8 throughput in the filtered test output |
| 2026-12-23 | `3c5a99c` | SkRe4karta | docs(qa): record protocol matrix, live limits and reproducible checks |
| 2026-12-23 | `7817612` | SkRe4karta | Add isolated WebRTC and repeated upstream tests, plus measured transport results |
| 2026-12-23 | `56dfef3` | SkRe4karta | fix(transport): drain worker streams and release validation and proxy pipe handles promptly |
| 2026-12-23 | `15b4a6e` | SkRe4karta | Release redirected streams promptly after validation and disconnect |
| 2026-12-23 | `d51e1d6` | SkRe4karta | test(network): restore peers under a live proxy and watch for direct TCP or UDP |
| 2026-12-23 | `f5a4ae0` | SkRe4karta | docs(qa): record live-core recovery timings and Telemost video failures |
| 2026-12-23 | `85e23d0` | SkRe4karta | Check upstream recovery and bidirectional UDP against isolated test peers |
| 2026-12-23 | `3df78c4` | SkRe4karta | test(transport): verify cancellation, readiness timeout and isolated loss of a nested worker |
| 2026-12-23 | `015867e` | SkRe4karta | Exercise timed startup, cancellation and ownership in the performance runner |
| 2026-12-23 | `b7ffade` | SkRe4karta | test(release): run pinned suites against the selected configuration and verify portable metadata |
| 2026-12-23 | `9270032` | SkRe4karta | test(perf): summarize medians, p95, package identity and sustained memory use |
| 2026-12-23 | `d874813` | SkRe4karta | docs(perf): record controlled comparisons, 100 reconnects and ten-minute loopback load |
| 2026-12-23 | `bb642d2` | SkRe4karta | Add before and after performance data and aggregate isolated run statistics |
| 2026-12-23 | `cdf0be6` | SkRe4karta | fix(ui): preserve colon labels and keep private URLs out of profile and subscription summaries |
| 2026-12-23 | `383da61` | SkRe4karta | test(ui): exercise CJK and Cyrillic labels, private imports and redacted failures at all scales |
| 2026-12-23 | `fdd306d` | SkRe4karta | Merge safer labels and international layout checks into the Windows candidate |
| 2026-12-23 | `e853db7` | SkRe4karta | Bound engine configuration delivery and refuse retries after incomplete tunnel cleanup |
| 2026-12-23 | `7ddb53c` | SkRe4karta | Retain active WFP protection through recovery errors and respect external proxy changes |
| 2026-12-23 | `161d524` | SkRe4karta | Build a checked portable archive and per-user offline installer with isolated verification |
| 2026-12-23 | `6cd07c3` | SkRe4karta | Wait for the connection owner asynchronously and limit stalled helper shutdown |
| 2026-12-23 | `9686ab3` | SkRe4karta | fix(vps): validate olcRTC images before service changes and timed rollback |
| 2026-12-23 | `76a73a9` | SkRe4karta | fix(vps): reject unknown meters and stop safely on RTC image drift |
| 2026-12-23 | `575920c` | SkRe4karta | Merge verified server restart and single-room member registry safeguards |
| 2026-12-23 | `cb70dbd` | SkRe4karta | test(ssh): distinguish service checks from preflight and verify uploaded engine pins |
| 2026-12-23 | `2071e81` | SkRe4karta | docs: refresh installation, upgrade and local build instructions for the Windows candidate |
| 2026-12-23 | `f0c8c34` | SkRe4karta | test(engines): simulate a blocked configuration reader on timeout and cancellation |
| 2026-12-23 | `e663cd3` | SkRe4karta | docs: reconstruct Windows history and document candidate protocol coverage and limitations |
| 2026-12-23 | `cece298` | SkRe4karta | docs: compare the measured release candidate with beta and account for all local checks |
| 2026-12-23 | `6bc1f16` | SkRe4karta | docs: index candidate commits and the tested Windows snapshot |
| 2026-12-23 | `a644f84` | SkRe4karta | fix(setup): normalize long Windows paths and exercise nested Unicode destinations |
| 2026-12-23 | `v1.0.0-rc.1` | SkRe4karta | docs: record the final installer validation and complete the candidate history |

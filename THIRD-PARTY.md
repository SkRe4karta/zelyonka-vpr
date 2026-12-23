# Сторонние компоненты

Проект содержит интерфейс Windows и код управления подключениями на C#. Готовые программы, библиотеки, ключи и профили в Git не хранятся. Для сборки см. [сценарий](scripts/Prepare-Cores.ps1). Сборка для Windows x64 сверяет SHA-256 компонентов с [CoreKit](src/Zelyonka.Core/CoreKit.cs).

| Компонент | Версия и источник | Использование |
| --- | --- | --- |
| [FlashCap](https://github.com/kekyo/FlashCap) | 1.14.0, Apache 2.0, Kouji Matsui | Видеокадры для QR по запросу. Текст лицензии Apache 2.0 включён в cores/LICENSE-olcRTC. |
| [ZXing.Net](https://www.nuget.org/packages/ZXing.Net/0.16.11) | 0.16.11, Apache 2.0, Michael Jahn и авторы ZXing | Локальное распознавание и создание QR-кодов. Текст лицензии Apache 2.0 включён в cores/LICENSE-olcRTC. |
| [Xray-core](https://github.com/XTLS/Xray-core/tree/676eaf66f8f05d4d558ee7a74b4736623d3feeb9) | v26.11.9, MPL 2.0 | Официальная Windows-сборка для Xray, WireGuard и локального моста olcRTC |
| [Wintun](https://www.wintun.net/) | Из того же архива Xray, условия в LICENSE-Wintun | Только режим адаптера |
| [sing-box](https://github.com/SagerNet/sing-box/tree/v1.14.10) | v1.14.10, GPL-3.0-or-later, см. LICENSE-sing-box | Отдельный процесс для TUN, [официальный выпуск Windows x64](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) без изменений |
| [tun2proxy](https://github.com/tun2proxy/tun2proxy/tree/v0.8.10) | v0.8.10, MIT, см. LICENSE-tun2proxy | Библиотека Windows x64 для TUN в процессе подключения |
| [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go/tree/08fe3d33bbb116be09a6183d02609311b8b0c9e8) | v3.1.20261116, MIT | Движок AmneziaWG для клиента и сервера |
| [wireguard-go](https://git.zx2c4.com/wireguard-go/) | Ревизия f333402bd9cb, MIT | Входит в Xray. Проверка пар использует тестовые каналы обоих проектов |
| [olcRTC](https://github.com/ghostlane-project/olcrtc/tree/ff6a3511d89898098df9f4ca93edcefe468193e9) | v0.19.0, Apache 2.0 | Процессы Windows и Linux. Изменения zelenoglasska в scripts/olcrtc-telemost.patch обрабатывают запросы ключевых кадров RTCP и ограничивают размер пакетов в VP8 Яндекс Телемоста. Дельта-кадр заимствован из транспорта Телемоста под лицензией MIT (cores/LICENSE-Telemost). NOTICE приложен к сборке |
| [kulikov0/whitelist-bypass](https://github.com/kulikov0/whitelist-bypass/tree/234f05059389e06395ca486f7183ec51b55520f5) | v0.5.3, MIT | Адаптированы код участника Телемоста, обработка RTP и транспорт VP8. Копия лицензии в src/Zelyonka.Telemost/LICENSE.upstream и cores/LICENSE-Telemost. |
| [Pion WebRTC](https://github.com/pion/webrtc/tree/v4.2.15) | v4.2.15, MIT | Отдельный клиент и сервер Телемоста. Состав зависимостей приведён в go.mod и NOTICE-Go.txt. |
| [SSH.NET](https://github.com/sshnet/SSH.NET/tree/eaa52dba9555ca1ce57972557277c46733987dc5) | 2026.0.1, MIT | SSH. Архив конфигурации передаётся по стандартному вводу команды |
| [Bouncy Castle](https://github.com/bcgit/bc-csharp) | 2.7.0 | Стандартная генерация ключевых пар X25519 для WireGuard и AmneziaWG |
| [YamlDotNet](https://github.com/YamlDotNet/YamlDotNet/releases/tag/v18.1.2) | 18.1.2, MIT | Чтение событий YAML. Привязка произвольных типов отключена |

**Изменённая версия Xray** собирается только для AmneziaWG. Изменения опубликованы в [xray-awg.patch](scripts/xray-awg.patch) на условиях MPL 2.0. В этом варианте используется API amneziawg-go/v3. Добавлены параметры amnezia и keepAliveRange для передачи проверенных полей в UAPI, сохранение полного заголовка пакета и совместимые импорты интерфейса TUN. Обычная версия Xray из архива остаётся без изменений. Для воспроизведения исходного кода примените патч через git apply к указанному коммиту Xray-core. Лицензия исходных файлов и уведомления авторов сохраняются. У распространяемого изменённого бинарного файла должен быть доступный получателям соответствующий исходный код.

**Источники по настройкам и совместимости**

- [Xray TUN для Windows](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/tun/README.md), [порядок правил Xray](https://xtls.github.io/en/config/routing.html), [v2rayN](https://github.com/2dust/v2rayN), [3x-ui](https://github.com/MHSanaei/3x-ui), [Remnawave](https://github.com/remnawave/panel).
- [WireGuard для Windows](https://git.zx2c4.com/wireguard-windows/about/), [AmneziaWG Windows](https://github.com/amnezia-vpn/amneziawg-windows-client), [Amnezia VPN](https://github.com/amnezia-vpn/amnezia-client).
- [olcRTC](https://github.com/ghostlane-project/olcrtc/blob/v0.19.0/docs/configuration.ru.md), [создание встречи Телемоста](https://yandex.ru/dev/yandex-360/telemost/ru/conferences/conference-create), [OAuth с PKCE](https://yandex.ru/dev/id/doc/ru/codes/code-url).
- [Выборочная маршрутизация Proton VPN](https://github.com/ProtonVPN/win-app), [модель защиты Mullvad](https://github.com/mullvad/mullvadvpn-app/blob/main/docs/security.md).
- [Поля исходящих узлов sing-box](https://github.com/SagerNet/sing-box/tree/cabe4b2386ce26fac20e9309bc1e59d45e84170d/option), [описание формата Mihomo](https://wiki.metacubex.one/en/config/proxies/vless/), [параметры TLS Mihomo](https://wiki.metacubex.one/en/config/proxies/tls/).
- [Ссылки Hysteria 2](https://v2.hysteria.network/docs/developers/URI-Scheme/), [исходящее подключение Xray](https://xtls.github.io/en/config/outbounds/hysteria.html), [транспорт Hysteria в Xray](https://xtls.github.io/en/config/transports/hysteria.html), [формат Hysteria 2 в Mihomo](https://wiki.metacubex.one/en/config/proxies/hysteria2/).

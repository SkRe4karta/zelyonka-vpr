# Сборка zelenoglasska для Windows

Для полной сборки нужны Windows x64, PowerShell 7.3+, Git for Windows, .NET SDK 10 и Go **1.27.5 windows/amd64**. Проверенная версия SDK — 10.0.405. Первичная подготовка скачивает зависимости и исходники. Версии ядер и их хеши зафиксированы в репозитории.

Если инструменты уже распакованы в `%LOCALAPPDATA%\zelyonka-vpr-dev\sdk` и `%LOCALAPPDATA%\zelyonka-vpr-dev\go`, в корне проекта выполните `.\scripts\Use-DevTools.ps1`. Сценарий подключает их только для текущего процесса PowerShell. Он также выбирает локальный кеш NuGet в `.cache`. При обычной установке SDK в PATH этот шаг можно пропустить.

```powershell
.\scripts\Prepare-Cores.ps1
.\scripts\Build-Portable.ps1 -Loopback
```

Получится папка `artifacts\release\zelenoglasska`, архив и файл SHA-256. При повторной сборке задайте другое имя, например `-Label local2`. Подготовленные ядра остаются в `artifacts\cores`. В Git они не входят.

В уже подготовленной локальной копии достаточно двух команд.

```powershell
.\scripts\Use-DevTools.ps1
.\scripts\Build-Portable.ps1 -Offline -Loopback -Label local2
```

Чтобы начать работу над интерфейсом до загрузки ядер, достаточно .NET SDK 10. Проверка конфигураций и запуск подключений требуют соответствующих файлов в `cores`.

```powershell
dotnet restore Zelyonka.slnx --locked-mode
dotnet run --project src/Zelyonka.Windows -- --demo
```

## Полная локальная поставка

Собирайте из нужного локального тега или из проверенной ветки. После сборки и проверок переносимой версии выполните из корня репозитория в PowerShell 7 x64

```powershell
.\scripts\Build-Release.ps1 -Portable .\artifacts\release\zelenoglasska
```

Сценарий использует 64-разрядный компилятор .NET Framework 4.8 из Windows, сверяет компоненты, собирает ZIP и установщик, проверяет распаковку, повторную установку и автономный запуск через локальные тесты. Подготовьте пустое место для новой папки `Release`. Повторная сборка с `-Label test02` создаст поставку в `artifacts\test02` и сохранит предыдущую. Тестовые исполняемые файлы в поставку не входят.

Дополнительные проверки описаны в [TESTING.md](TESTING.md) и [PROTOCOLS_REPORT.md](PROTOCOLS_REPORT.md).

## Структура

- [Zelyonka.Core](../src/Zelyonka.Core) — модели, импорт, политика маршрутов, генерация конфигураций, OAuth и SSH.
- [Zelyonka.Windows](../src/Zelyonka.Windows) — окна WPF, редакторы, DPAPI, локальный помощник, WFP и управление процессами.
- [Zelyonka.Telemost](../src/Zelyonka.Telemost) — отдельное ядро для двух гостей на Go и Pion WebRTC.
- [Deploy](../src/Zelyonka.Core/Deploy) — проверка VPS, установка и управление принадлежащей профилю службой.
- [Проверки](../tests/Zelyonka.Checks) и [сценарии сборки](../scripts) — синтетические данные, локальные стенды, тестовые пары WireGuard, проверка ZIP.

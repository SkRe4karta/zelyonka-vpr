# zelyonka vpr

Клиент для Windows на C# и WPF. В проект входят Xray, WireGuard, AmneziaWG и olcRTC с Яндекс Телемостом.

Разработка ведётся на .NET 10. Пока сетевые испытания не завершены, не используйте сборку для защиты чувствительных данных. Локальные проверки работают на вымышленных профилях.

```powershell
dotnet build Zelyonka.slnx
dotnet run --project tests/Zelyonka.Checks
dotnet run --project src/Zelyonka.Windows
```

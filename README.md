# NetShield 0.8 (Release v4 — net10.0-windows)

Исправленный релизный архив NetShield 0.8 с устранением падения при вызове `netsh` (`Allow_Loopback_v6` / `127.0.0.1`), защитой от необработанных исключений в `App.xaml.cs` и `MainWindow.xaml.cs`, а также поддержкой режимов «База конфигов» и «Открытые домены».

## Сборка и запуск (от имени администратора)
```powershell
dotnet clean -c Release
dotnet build NetShield.slnx -c Release -f net10.0-windows --no-restore
.\src\NetShield.App\bin\Release\net10.0-windows\NetShield.exe
```

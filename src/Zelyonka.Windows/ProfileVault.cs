using System.Security.Cryptography;
using System.Text.Json;

namespace Zelyonka.Windows;

internal sealed class ProfileVault(string folder)
{
    internal static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "zelyonka-vpr");
    internal bool IsLab { get; private init; }
    internal static ProfileVault SingleStand()
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "zelyonka-vpr-lab");
        string[] candidates = Directory.Exists(root) ? Directory.GetDirectories(root).Where(dir =>
            File.Exists(Path.Combine(dir, "state.vprdata")) &&
            (File.GetAttributes(dir) & FileAttributes.ReparsePoint) == 0 &&
            System.Net.IPAddress.TryParse(Path.GetFileName(dir), out var ip) && ip.ToString() == Path.GetFileName(dir))
            .Take(2).ToArray() : [];
        if (candidates.Length != 1)
            throw new ClientException("Нужен один настроенный стенд. Выберите его через --lab с адресом VPS.");
        return Lab(Path.GetFileName(candidates[0]));
    }
    internal static ProfileVault Lab(string address)
    {
        if (!System.Net.IPAddress.TryParse(address, out var ip) || ip.ToString() != address ||
            ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || !Networks.IsPublic(ip))
            throw new ClientException("Для стенда нужен полный внешний IPv4-адрес VPS.");
        return new ProfileVault(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "zelyonka-vpr-lab", address)) { IsLab = true };
    }

    internal void CreateLab(ClientState state)
    {
        if (!IsLab || File.Exists(Location) || File.Exists(Backup))
            throw new ClientException("Стенд уже содержит данные.");
        StateValidation.Check(state);
        Directory.CreateDirectory(folder);
        var stage = Location + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(stage, Protect(state));
            File.Move(stage, Location, overwrite: false);
        }
        finally { if (File.Exists(stage)) File.Delete(stage); }
    }
    internal string Location => Path.Combine(folder, "state.vprdata");
    internal string Backup => Location + ".prev";
    private static readonly byte[] Entropy = "zelyonka vpr/state/v1"u8.ToArray();
    private const int MaxSize = 64 * 1024 * 1024;
    internal ClientState Load()
    {
        if (!File.Exists(Location))
        {
            if (File.Exists(Backup))
                throw new ClientException("Основное хранилище отсутствует. Можно восстановить предыдущую копию.");
            return new ClientState();
        }
        return Read(Location);
    }

    internal static byte[] Protect<T>(T model)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(model);
        try
        {
            if (bytes.Length >= MaxSize - 8192)
                throw new ClientException("Хранилище достигло лимита 64 МБ.");
            return ProtectedData.Protect(bytes, Entropy, DataProtectionScope.CurrentUser);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static T Decrypt<T>(byte[] file)
    {
        if (file.Length is 0 or > MaxSize)
            throw new ClientException("Превышен допустимый размер данных.");
        var bytes = ProtectedData.Unprotect(file, Entropy, DataProtectionScope.CurrentUser);
        try
        {
            return JsonSerializer.Deserialize<T>(bytes, new JsonSerializerOptions { AllowDuplicateProperties = false, RespectNullableAnnotations = true }) ??
                throw new ClientException("Файл повреждён.");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static ClientState Read(string file)
    {
        if (new FileInfo(file).Length > MaxSize)
            throw new ClientException("Слишком большой файл хранилища.");
        var state = Decrypt<ClientState>(File.ReadAllBytes(file));
        StateValidation.Check(state);
        return state;
    }
    internal void Save(ClientState state)
    {
        Directory.CreateDirectory(folder);
        Atomic(Location, Protect(state), Backup);
    }
    internal static void Atomic(string dest, byte[] encrypted, string? backup = null)
    {
        string stage = dest + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(encrypted);
                output.Flush(flushToDisk: true);
            }
            if (File.Exists(dest))
                File.Replace(stage, dest, backup);
            else
                File.Move(stage, dest);
        }
        finally { if (File.Exists(stage)) File.Delete(stage); }
    }
}

internal static class Feedback
{
    internal static string Explain(Exception e) => e switch
    {
        ClientException safe => safe.Message,
        OperationCanceledException => "Операция отменена или истекло время ожидания.",
        CryptographicException => "Windows не смогла расшифровать данные. Проверьте учётную запись Windows и целостность файла.",
        UnauthorizedAccessException => "Нет доступа к файлу или системной функции.",
        HttpRequestException => "Не удалось получить ответ по HTTPS. Проверьте сеть и сертификат сервиса.",
        System.Net.Sockets.SocketException => "Сетевое соединение недоступно. Проверьте адрес и порт.",
        System.ComponentModel.Win32Exception { NativeErrorCode: 1223 } => "Запрос прав администратора отменён.",
        FileNotFoundException => "Файл не найден. Проверьте расположение.",
        IOException => "Не удалось прочитать или записать файл. Проверьте доступ и свободное место.",
        JsonException => "Не удалось прочитать JSON. Проверьте формат.",
        InvalidDataException => "Файл повреждён или имеет неподдерживаемый формат.",
        _ => "Операция не выполнена. Тип ошибки — " + e.GetType().Name + "."
    };
}

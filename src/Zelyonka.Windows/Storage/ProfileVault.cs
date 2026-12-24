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
    // Each process writes only over the exact encrypted snapshot it loaded.
    // The stand and the UI may share a file across Windows sessions.
    private byte[]? revision;
    private byte[]? lastSaved;
    private static readonly JsonSerializerOptions Strict = new()
    {
        AllowDuplicateProperties = false, RespectNullableAnnotations = true
    };
    internal ClientState Load()
    {
        if (!File.Exists(Location))
        {
            if (File.Exists(Backup))
                throw new ClientException("Основное хранилище отсутствует. Можно восстановить предыдущую копию.");
            revision = lastSaved = null;
            return new ClientState();
        }
        var state = Read(Location, out var hash, out var fingerprint);
        lastSaved = fingerprint;
        revision = hash;
        return state;
    }

    internal static byte[] Protect<T>(T model)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(model);
        try { return Seal(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    private static byte[] Seal(byte[] bytes)
    {
        if (bytes.Length >= MaxSize - 8192)
            throw new ClientException("Хранилище достигло лимита 64 МБ.");
        return ProtectedData.Protect(bytes, Entropy, DataProtectionScope.CurrentUser);
    }
    internal static T Decrypt<T>(byte[] file) => Decrypt<T>(file, out _);
    private static T Decrypt<T>(byte[] file, out byte[] fingerprint)
    {
        if (file.Length is 0 or > MaxSize)
            throw new ClientException("Превышен допустимый размер данных.");
        var bytes = ProtectedData.Unprotect(file, Entropy, DataProtectionScope.CurrentUser);
        try
        {
            fingerprint = SHA256.HashData(bytes);
            return JsonSerializer.Deserialize<T>(bytes, Strict) ??
                throw new ClientException("Файл повреждён.");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static ClientState Read(string file) => Read(file, out _, out _);
    private static ClientState Read(string file, out byte[] hash, out byte[] fingerprint)
    {
        using var input = File.OpenRead(file);
        if (input.Length is 0 or > MaxSize)
            throw new ClientException("Слишком большой файл хранилища.");
        var encrypted = GC.AllocateUninitializedArray<byte>((int)input.Length);
        input.ReadExactly(encrypted);
        var state = Decrypt<ClientState>(encrypted, out fingerprint);
        StateValidation.Check(state);
        hash = SHA256.HashData(encrypted);
        return state;
    }
    internal void Save(ClientState state)
    {
        Directory.CreateDirectory(folder);
        using var gate = new FileStream(Location + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite,
            FileShare.None, 1, FileOptions.DeleteOnClose);
        if (File.Exists(Location))
        {
            using var file = File.OpenRead(Location);
            if (revision == null || file.Length > MaxSize || !revision.AsSpan().SequenceEqual(SHA256.HashData(file)))
                throw Changed();
        }
        else if (revision != null || File.Exists(Backup)) throw Changed();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(state);
        try
        {
            // A no-op close should never rotate the last good backup away.
            byte[] fingerprint = SHA256.HashData(bytes);
            if (lastSaved != null && CryptographicOperations.FixedTimeEquals(lastSaved, fingerprint)) return;
            var sealedState = Seal(bytes);
            Atomic(Location, sealedState, Backup);
            revision = SHA256.HashData(sealedState);
            lastSaved = fingerprint;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }

        static ClientException Changed() => new("Профили изменены в другой копии клиента. Перезапустите приложение, чтобы загрузить изменения.");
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
        System.ComponentModel.Win32Exception => "Windows не смогла выполнить системную операцию. Проверьте права и доступность компонентов.",
        FileNotFoundException => "Файл не найден. Проверьте расположение.",
        IOException => "Не удалось прочитать или записать файл. Проверьте доступ и свободное место.",
        JsonException => "Не удалось прочитать JSON. Проверьте формат.",
        InvalidDataException => "Файл повреждён или имеет неподдерживаемый формат.",
        _ => "Операция не выполнена. Тип ошибки — " + e.GetType().Name + "."
    };
}

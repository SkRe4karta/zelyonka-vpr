// Builds with the Windows .NET Framework compiler. No external runtime installer.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Windows.Forms;

[assembly: AssemblyTitle("zelenoglasska Setup")]
[assembly: AssemblyProduct("zelenoglasska")]
[assembly: AssemblyCompany("SkRe4karta")]

internal static class Setup
{
    const string Product = "zelenoglasska";
    const string MainFile = Product + ".exe";
    const string Prefix = Product + "/";
    static readonly string Title = Product + " " + Package.Version;

    [STAThread]
    static int Main(string[] args)
    {
        bool verify = args.Length == 2 && args[0] == "--verify-package";
        bool update = args.Length == 1 && args[0] == "--stage-update";
        if (!verify && !update && args.Length != 0) return 64;
        try
        {
            AppContext.SetSwitch("Switch.System.IO.UseLegacyPathHandling", false);
            AppContext.SetSwitch("Switch.System.IO.BlockLongPaths", false);
            var root = verify ? Path.GetFullPath(args[1]) :
                Path.Combine(LocalFolder(Environment.SpecialFolder.LocalApplicationData), "Programs");
            string destination = Path.Combine(root, Product, Package.Version);
            if (!verify && !update)
            {
                Application.EnableVisualStyles();
                if (MessageBox.Show("Установить " + Title + " для текущего пользователя?\n\n" + destination +
                    "\n\nУстановщик добавит ярлык в меню «Пуск». Сеть и автозапуск останутся без изменений." +
                    "\nЕсли открыта прежняя версия, закройте её через Ctrl+Q. Автозапуск можно включить в новой версии.",
                    Title, MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK) return 0;
            }
            Install(destination);
            // The running client already obtained consent. Its existing
            // shortcuts are switched only after this process succeeds.
            if (update) { Shortcut(destination); return 0; }
            if (verify)
            {
                // Use exactly the same install and validation paths without
                // touching the Start menu, registry, vault or a running client.
                Install(destination);
                File.WriteAllText(Path.Combine(root, "package.log"), "PASS  verified payload and repeat installation\n");
                return 0;
            }
            try { Shortcut(destination); }
            catch
            {
                MessageBox.Show("Установка завершена. Создать ярлык не удалось. Файл запуска\n\n" +
                    Path.Combine(destination, MainFile), Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 0;
            }
            MessageBox.Show("Готово. Откройте «" + Title + "» в меню «Пуск».", Title,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        catch (Exception ex)
        {
            if (verify || update) return ex is InvalidDataException ? 11 : ex is PathTooLongException ? 12 :
                ex is UnauthorizedAccessException ? 13 : ex is IOException ? 14 : 1;
            if (!verify)
                MessageBox.Show(ex is InvalidDataException ?
                    "Файлы не прошли проверку. Если эта версия уже установлена, проверьте её папку. " +
                    "Повреждённые или изменённые файлы оставлены на месте." :
                    "Установка не завершена. Проверьте доступ к папке приложений и свободное место.",
                    Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    static void Check(bool ok)
    {
        if (!ok) throw new InvalidDataException();
    }

    static string Hash(Stream stream)
    {
        using (var h = SHA256.Create())
            return BitConverter.ToString(h.ComputeHash(stream)).Replace("-", "");
    }

    static void PlainPath(string path)
    {
        for (var dir = new DirectoryInfo(path); dir != null; dir = dir.Parent)
            if (dir.Exists) Check((dir.Attributes & FileAttributes.ReparsePoint) == 0);
    }

    static string Contained(string directory, string relative)
    {
        Check(!String.IsNullOrEmpty(relative) && !Path.IsPathRooted(relative) &&
            relative.IndexOfAny(new[] {'\\', ':', '\0'}) < 0);
        foreach (var part in relative.Split('/'))
            Check(part.Length > 0 && part != "." && part != ".." && part.TrimEnd(' ', '.') == part);
        var file = Path.GetFullPath(Path.Combine(directory, relative.Replace('/', Path.DirectorySeparatorChar)));
        Check(file.StartsWith(Path.GetFullPath(directory) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
        return file;
    }

    static void ValidateTree(string directory)
    {
        PlainPath(directory);
        var left = new Dictionary<string, string>(Package.Files, StringComparer.Ordinal);
        Check(left.ContainsKey(MainFile));
        var pending = new Stack<string>();
        pending.Push(directory);
        while (pending.Count != 0)
        {
            foreach (var item in new DirectoryInfo(pending.Pop()).GetFileSystemInfos())
            {
                Check((item.Attributes & FileAttributes.ReparsePoint) == 0);
                if (item is DirectoryInfo)
                {
                    pending.Push(item.FullName);
                    continue;
                }
                string rel = item.FullName.Substring(directory.Length + 1).Replace('\\', '/');
                string digest;
                Check(left.TryGetValue(rel, out digest));
                using (var stream = File.OpenRead(item.FullName))
                    Check(stream.Length < 150L * 1024 * 1024 && Hash(stream) == digest);
                left.Remove(rel);
            }
        }
        Check(left.Count == 0);
    }

    static void Install(string destination)
    {
        // Use the extended namespace only after normalising a fully qualified
        // directory. The regular path remains available to the Windows shell.
        string full = Path.GetFullPath(destination);
        Check(full.Length > 3 && full[1] == ':' && full[2] == Path.DirectorySeparatorChar);
        destination = @"\\?\" + full;
        using (var embedded = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
        {
            Check(embedded != null && Hash(embedded) == Package.ArchiveHash);
            embedded.Position = 0;
            if (Directory.Exists(destination)) { ValidateTree(destination); return; }
            var parent = Path.GetDirectoryName(destination);
            PlainPath(parent);
            Directory.CreateDirectory(parent);
            PlainPath(parent);
            string stage = Path.Combine(parent, ".new-" + Guid.NewGuid().ToString("N"));
            Check(!Directory.Exists(stage));
            Directory.CreateDirectory(stage);
            var created = new Stack<string>();
            var subdirs = new HashSet<string>();
            bool moved = false;
            try
            {
                var files = new HashSet<string>(Package.Files.Keys, StringComparer.Ordinal);
                using (var archive = new ZipArchive(embedded, ZipArchiveMode.Read, true))
                {
                    foreach (var entry in archive.Entries)
                    {
                        Check(entry.FullName.StartsWith(Prefix, StringComparison.Ordinal));
                        var relative = entry.FullName.Substring(Prefix.Length);
                        Check(files.Remove(relative) && entry.Length > 0 && entry.Length < 150L * 1024 * 1024);
                        string path = Contained(stage, relative);
                        string directory = Path.GetDirectoryName(path);
                        if (directory != stage)
                        {
                            Check(Path.GetDirectoryName(directory) == stage);
                            Directory.CreateDirectory(directory);
                            subdirs.Add(directory);
                        }
                        PlainPath(directory);
                        using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        {
                            created.Push(path);
                            using (var input = entry.Open()) input.CopyTo(output);
                            Check(output.Length == entry.Length);
                        }
                    }
                }
                Check(files.Count == 0);
                ValidateTree(stage);
                Directory.Move(stage, destination);
                moved = true;
            }
            finally
            {
                // Do not remove anything not created by this installation.
                if (!moved)
                {
                    foreach (var path in created)
                    {
                        PlainPath(Path.GetDirectoryName(path));
                        File.Delete(path);
                    }
                    foreach (var dir in subdirs) Directory.Delete(dir, false);
                    Directory.Delete(stage, false);
                }
            }
        }
    }

    static string LocalFolder(Environment.SpecialFolder folder)
    {
        string path = Environment.GetFolderPath(folder);
        if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path) || Path.GetPathRoot(path).Length < 3)
            throw new DirectoryNotFoundException();
        return Path.GetFullPath(path);
    }

    static void Shortcut(string destination)
    {
        string programs = LocalFolder(Environment.SpecialFolder.Programs);
        string name = Path.Combine(programs, Title + ".lnk");
        PlainPath(programs);
        if (File.Exists(name)) Check((File.GetAttributes(name) & FileAttributes.ReparsePoint) == 0);
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true));
        try
        {
            dynamic link = shell.CreateShortcut(name);
            try
            {
                var target = Path.Combine(destination, MainFile);
                if (File.Exists(name))
                {
                    Check(String.Equals((string)link.TargetPath, target, StringComparison.OrdinalIgnoreCase) &&
                        String.IsNullOrEmpty((string)link.Arguments));
                    return;
                }
                link.TargetPath = target;
                link.WorkingDirectory = destination;
                link.Description = Title;
                link.Save();
            }
            finally { Marshal.ReleaseComObject(link); }
        }
        finally { Marshal.ReleaseComObject(shell); }
    }
}

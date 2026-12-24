using System.Text.Json.Nodes;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace Zelyonka.Core;

// Streaming parser, no type construction, YAML aliases or external includes.
// Scalars stay strings. Individual protocol fields are validated by XrayImport.
internal static class SubscriptionYaml
{
    internal static JsonObject Read(string text)
    {
        var doc = ReadDocument(text);
        if (doc["proxies"] is not JsonArray)
            throw new ClientException("В YAML не найден список proxies.");
        return doc;
    }

    internal static JsonObject ReadDocument(string text)
    {
        try
        {
            using var input = new StringReader(text);
            var events = new Parser(input);
            int budget = 100_000;
            JsonNode ReadNode(int level)
            {
                if (--budget < 0 || level > 24)
                    throw new ClientException("Слишком сложная структура YAML.");
                if (events.Current is not NodeEvent node || !node.Anchor.IsEmpty || !node.Tag.IsEmpty)
                    throw new ClientException("Теги, ссылки и якоря YAML в подписке не разрешены.");
                if (events.TryConsume<Scalar>(out var scalar))
                {
                    if (scalar.Value.Length > 65_536)
                        throw new ClientException("Слишком длинное значение YAML.");
                    return JsonValue.Create(scalar.Value)!;
                }
                if (events.TryConsume<SequenceStart>(out _))
                {
                    var items = new JsonArray();
                    while (!events.TryConsume<SequenceEnd>(out _))
                        items.Add(ReadNode(level + 1));
                    return items;
                }
                events.Consume<MappingStart>();
                var map = new JsonObject();
                while (!events.TryConsume<MappingEnd>(out _))
                {
                    if (events.Current is not Scalar)
                        throw new ClientException("Для имени поля YAML нужна строка.");
                    var key = ReadNode(level + 1).ToString();
                    if (key.Length is 0 or > 512 || key == "<<" || map.ContainsKey(key))
                        throw new ClientException("Недопустимый или повторяющийся ключ YAML.");
                    map[key] = ReadNode(level + 1);
                }
                return map;
            }
            events.Consume<StreamStart>();
            events.Consume<DocumentStart>();
            var root = ReadNode(0);
            events.Consume<DocumentEnd>();
            events.Consume<StreamEnd>();
            return root as JsonObject ?? throw new ClientException("В YAML ожидается набор полей.");
        }
        catch (Exception ex) when (ex is YamlException or ArgumentException or FormatException or InvalidOperationException or OverflowException)
        {
            throw new ClientException("Ошибка разбора YAML. Проверьте вложенность, кавычки и отступы.");
        }
    }
}

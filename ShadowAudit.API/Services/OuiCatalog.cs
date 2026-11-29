namespace ShadowAudit.API.Services;

// Fabricante a partir de los 3 primeros bytes de la MAC (registro publico de la IEEE).
public static class OuiCatalog
{
    private static readonly Lazy<Dictionary<string, string>> Map = new(Load);

    public static int Count => Map.Value.Count;

    public static string? Vendor(string mac)
    {
        var hex = new string(mac.Where(Uri.IsHexDigit).ToArray());
        if (hex.Length < 6) return null;
        return Map.Value.TryGetValue(hex[..6].ToUpperInvariant(), out var name) ? name : null;
    }

    private static Dictionary<string, string> Load()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        using var stream = typeof(OuiCatalog).Assembly.GetManifestResourceStream("oui.txt");
        if (stream is null) return map;
        using var reader = new StreamReader(stream);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length < 8 || line[6] != ';') continue;
            map[line[..6]] = line[7..];
        }
        return map;
    }
}
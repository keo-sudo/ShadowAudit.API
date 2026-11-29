using System.Net;
using System.Net.Sockets;

namespace ShadowAudit.API.Services;

// Pais de una IP publica IPv4 con una tabla incluida en el proyecto (ninguna IP sale a internet).
public static class GeoIp
{
    private sealed record Table(uint[] Starts, uint[] Ends, string[] Countries);

    private static readonly Lazy<Table> Data = new(Load);

    public static int Count => Data.Value.Starts.Length;

    public static string? Country(string? ip)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return null;
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
        if (addr.AddressFamily != AddressFamily.InterNetwork || IsLocal(addr)) return null;

        var b = addr.GetAddressBytes();
        var value = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        var t = Data.Value;
        var i = Array.BinarySearch(t.Starts, value);
        if (i < 0) i = ~i - 1;
        return i >= 0 && value <= t.Ends[i] ? t.Countries[i] : null;
    }

    private static bool IsLocal(IPAddress a)
    {
        var b = a.GetAddressBytes();
        return b[0] == 0 || b[0] == 10 || b[0] == 127
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254)
            || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
    }

    private static Table Load()
    {
        var starts = new List<uint>();
        var ends = new List<uint>();
        var countries = new List<string>();
        using var stream = typeof(GeoIp).Assembly.GetManifestResourceStream("geoip-v4.txt");
        if (stream is null) return new Table(Array.Empty<uint>(), Array.Empty<uint>(), Array.Empty<string>());
        using var reader = new StreamReader(stream);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var p = line.Split(';');
            if (p.Length != 3 || p[2].Length != 2) continue;
            if (!uint.TryParse(p[0], out var s) || !uint.TryParse(p[1], out var e)) continue;
            starts.Add(s);
            ends.Add(e);
            countries.Add(p[2]);
        }
        return new Table(starts.ToArray(), ends.ToArray(), countries.ToArray());
    }
}
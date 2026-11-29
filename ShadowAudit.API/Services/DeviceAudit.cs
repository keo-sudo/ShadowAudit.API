using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Text.RegularExpressions;
using ShadowAudit.API.Models;

namespace ShadowAudit.API.Services;

public record NetworkDevicesRequest(
    [Required(ErrorMessage = "Pega la salida del comando.")]
    [StringLength(20000, MinimumLength = 10, ErrorMessage = "La salida debe tener entre 10 y 20000 caracteres.")]
    string Output,

    [MaxLength(100, ErrorMessage = "Puedes enviar hasta 100 direcciones MAC conocidas.")]
    string[]? KnownMacs = null,

    [StringLength(100, ErrorMessage = "La etiqueta no puede pasar de 100 caracteres.")]
    string? Label = null,

    [StringLength(20000, ErrorMessage = "La lista del router no puede pasar de 20000 caracteres.")]
    string? RouterList = null,

    Dictionary<string, string>? Names = null);

public record NetworkDevice(
    string Ip, string Mac, string Type, bool PrivateMac, bool? Known,
    string? Vendor = null, string? Name = null, string? Kind = null, string Source = "arp");

public record DevicesAudit(
    string Risk, int Total, int Unknown, List<NetworkDevice> Devices, List<string> SharedMacs, string Advice);

// Analiza la salida de "arp -a" (y opcionalmente la lista del router) pegada por el usuario.
// No ejecuta nada ni guarda el texto.
public static class DeviceAudit
{
    private sealed record Row(string Ip, string Mac, string Type, string? Name, string Source);

    private static readonly Regex Line = new(
        @"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f]{2}(?:[-:][0-9a-f]{2}){5})\s+(\S+)",
        RegexOptions.IgnoreCase | RegexOptions.Multiline);

    private static readonly Regex MacShape = new(@"^[0-9a-f]{2}([-:][0-9a-f]{2}){5}$", RegexOptions.IgnoreCase);
    private static readonly Regex MacAny = new(@"[0-9a-f]{2}(?:[-:][0-9a-f]{2}){5}", RegexOptions.IgnoreCase);
    private static readonly Regex IpAny = new(@"\b\d{1,3}(?:\.\d{1,3}){3}\b");
    private static readonly Regex Splitter = new(@"\t|\||;|\s{2,}");

    private static readonly HashSet<string> NoiseWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "wireless", "wifi", "wi-fi", "wlan", "lan", "inalambrico", "cableado", "wired", "conectado",
        "connected", "activo", "active", "dhcp", "static", "dynamic", "2.4ghz", "5ghz", "2.4g", "5g",
        "unknown", "desconocido"
    };

    // Devuelve la MAC en formato aa-bb-cc-dd-ee-ff, o null si no tiene forma de MAC.
    public static string? NormalizeMac(string? mac) =>
        mac is not null && MacShape.IsMatch(mac.Trim())
            ? mac.Trim().ToLowerInvariant().Replace(':', '-')
            : null;

    // Deja solo letras, numeros y signos simples; sin caracteres raros ni nombres larguisimos.
    public static string? CleanName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var clean = Regex.Replace(raw, @"[^\p{L}\p{N} ._'\-]", "").Trim();
        if (clean.Length < 2) return null;
        return clean.Length > 40 ? clean[..40] : clean;
    }

    // Lee la tabla de dispositivos conectados que el usuario copia de su router (una fila por linea).
    public static List<(string? Ip, string Mac, string? Name)> ParseRouterList(string? text)
    {
        var result = new List<(string? Ip, string Mac, string? Name)>();
        if (string.IsNullOrWhiteSpace(text)) return result;

        foreach (var line in text.Split('\n'))
        {
            var macMatch = MacAny.Match(line);
            if (!macMatch.Success) continue;
            var mac = NormalizeMac(macMatch.Value);
            if (mac is null || mac == "ff-ff-ff-ff-ff-ff" || mac.StartsWith("01-00-5e")) continue;

            string? ip = null;
            var ipMatch = IpAny.Match(line);
            if (ipMatch.Success && IPAddress.TryParse(ipMatch.Value, out var parsed)) ip = parsed.ToString();

            var rest = MacAny.Replace(IpAny.Replace(line, " "), " ");
            var name = Splitter.Split(rest)
                .Select(CleanName)
                .FirstOrDefault(c => c is not null && c.Any(char.IsLetter) && !NoiseWords.Contains(c));
            result.Add((ip, mac, name));
        }
        return result;
    }

    public static DevicesAudit? Analyze(
        string text, IReadOnlyCollection<string>? knownMacs,
        string? routerList = null, IReadOnlyDictionary<string, string>? names = null)
    {
        var known = (knownMacs ?? Array.Empty<string>())
            .Select(NormalizeMac).Where(m => m is not null).Select(m => m!).ToHashSet();

        var seen = new HashSet<string>();
        var rows = new List<Row>();
        foreach (Match m in Line.Matches(text))
        {
            if (!IPAddress.TryParse(m.Groups[1].Value, out var ip)) continue;
            var mac = NormalizeMac(m.Groups[2].Value)!;
            if (IsNoise(ip, mac) || !seen.Add($"{ip}|{mac}")) continue;
            rows.Add(new Row(ip.ToString(), mac, m.Groups[3].Value, null, "arp"));
        }

        // La lista del router aporta nombres y dispositivos dormidos que arp no ve.
        foreach (var (routerIp, routerMac, routerName) in ParseRouterList(routerList))
        {
            var found = rows.FindIndex(r => r.Mac == routerMac);
            if (found >= 0)
            {
                if (rows[found].Name is null && routerName is not null)
                    rows[found] = rows[found] with { Name = routerName };
            }
            else if (seen.Add($"{routerIp}|{routerMac}"))
            {
                rows.Add(new Row(routerIp ?? "(sin IP)", routerMac, "router", routerName, "router"));
            }
        }
        if (rows.Count == 0) return null;

        // Nombres pedidos por el script (DNS inverso, nbtstat).
        if (names is not null)
        {
            for (var k = 0; k < rows.Count; k++)
            {
                if (rows[k].Name is null && names.TryGetValue(rows[k].Ip, out var given) && CleanName(given) is string clean)
                    rows[k] = rows[k] with { Name = clean };
            }
        }

        var devices = rows.Select(r =>
        {
            var isPrivate = (Convert.ToInt32(r.Mac[..2], 16) & 0x02) != 0;
            var vendor = isPrivate ? null : OuiCatalog.Vendor(r.Mac);
            return new NetworkDevice(r.Ip, r.Mac, r.Type, isPrivate,
                known.Count == 0 ? null : known.Contains(r.Mac),
                vendor, r.Name, DeviceGuess.Describe(r.Name, vendor, isPrivate), r.Source);
        }).ToList();

        var shared = devices.GroupBy(d => d.Mac).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        var unknown = known.Count == 0 ? 0 : devices.Count(d => d.Known == false);

        var risk = unknown >= 3 ? "alto"
                 : unknown > 0 || shared.Count > 0 ? RiskLevels.Medium
                 : RiskLevels.Low;

        var advice = new List<string>();
        if (unknown > 0)
            advice.Add("Hay dispositivos que no reconoces. Revisa en el panel de tu router la lista de conectados y cambia la clave del wifi si no son tuyos.");
        if (shared.Count > 0)
            advice.Add("Dos IPs comparten la misma MAC: suele ser un router con varias direcciones, pero también puede indicar un ataque a la red. Revísalo en el router.");
        if (advice.Count == 0)
            advice.Add(known.Count == 0
                ? "Para saber cuáles no reconoces, vuelve a enviar con knownMacs (las MAC de tus dispositivos)."
                : "Todos los dispositivos de la lista son conocidos.");

        return new DevicesAudit(risk, devices.Count, unknown, devices, shared, string.Join(" ", advice));
    }

    // Direcciones de difusión y multicast: no son dispositivos reales.
    private static bool IsNoise(IPAddress ip, string mac) =>
        ip.GetAddressBytes()[0] >= 224 || mac == "ff-ff-ff-ff-ff-ff" || mac.StartsWith("01-00-5e");
}
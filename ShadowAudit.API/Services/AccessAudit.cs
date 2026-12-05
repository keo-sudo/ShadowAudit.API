using System.Net;
using System.Net.Sockets;
using ShadowAudit.API.Models;

namespace ShadowAudit.API.Services;

public record AccessEvent(string Action, string Ip, string UserAgent, DateTime At);

public record AccessResult(
    string Risk, bool HasBaseline, int LoginSuccesses, int FailedLast24h,
    IReadOnlyList<string> NewIps, IReadOnlyList<string> NewDevices, IReadOnlyList<string> Findings,
    IReadOnlyList<string>? NewCountries = null,
    IReadOnlyList<AccessDevice>? Devices = null);

// Un navegador en un sistema (ej. "Chrome en Windows") con su pais y fechas de uso.
public record AccessDevice(string Name, string? Country, DateTime FirstUse, DateTime LastUse, int Logins, bool IsNew);

// Revisa el registro de accesos de la propia cuenta y busca actividad rara.
public static class AccessAudit
{
    private static readonly string[] FailActions = { "LoginFailed", "LoginFailed2FA", "LoginBlocked" };

    public static AccessResult Analyze(IReadOnlyCollection<AccessEvent> events, DateTime nowUtc, Func<string, string?>? countryOf = null, Func<string, string?>? placeOf = null)
    {
        var findings = new List<string>();
        var risk = RiskLevels.Low;

        var successes = events.Where(e => e.Action == "LoginSuccess").OrderBy(e => e.At).ToList();
        var recentFrom = nowUtc.AddDays(-7);
        var baseline = successes.Where(e => e.At < recentFrom).ToList();
        var recent = successes.Where(e => e.At >= recentFrom).ToList();
        var hasBaseline = baseline.Count > 0;

        var newIps = new List<string>();
        var newDevices = new List<string>();
        var newCountries = new List<string>();
        if (hasBaseline)
        {
            var knownIps = baseline.Select(e => e.Ip).ToHashSet();
            var knownAgents = baseline.Select(e => e.UserAgent).ToHashSet();
            newIps = recent.Where(e => !knownIps.Contains(e.Ip)).Select(e => Describe(e.Ip, countryOf)).Distinct().ToList();
            newDevices = recent.Where(e => !knownAgents.Contains(e.UserAgent)).Select(e => ShortAgent(e.UserAgent)).Distinct().ToList();
            if (countryOf is not null)
            {
                var knownCountries = baseline.Select(e => countryOf(e.Ip)).Where(c => c is not null).ToHashSet();
                if (knownCountries.Count > 0)
                    newCountries = recent.Select(e => countryOf(e.Ip))
                        .Where(c => c is not null && !knownCountries.Contains(c))
                        .Select(c => c!).Distinct().ToList();
            }
        }
        else
        {
            findings.Add("Todavía no hay historial de más de 7 días para detectar IPs o navegadores nuevos.");
        }

        if (newIps.Count > 0)
        {
            findings.Add($"Entraste desde {newIps.Count} IP(s) que no habías usado antes.");
            risk = Max(risk, RiskLevels.Medium);
        }
        if (newDevices.Count > 0)
        {
            findings.Add($"Entraste con {newDevices.Count} navegador(es) o dispositivo(s) nuevo(s).");
            risk = Max(risk, RiskLevels.Medium);
        }

        if (newCountries.Count > 0)
        {
            findings.Add($"Entraste desde un país que no habías usado antes: {string.Join(", ", newCountries)}.");
            risk = Max(risk, RiskLevels.Medium);
        }

        var failed = events.Count(e => FailActions.Contains(e.Action) && e.At >= nowUtc.AddHours(-24));
        if (failed >= 10)
        {
            findings.Add($"{failed} intentos de acceso fallidos en las últimas 24 horas.");
            risk = Max(risk, "alto");
        }
        else if (failed >= 5)
        {
            findings.Add($"{failed} intentos de acceso fallidos en las últimas 24 horas.");
            risk = Max(risk, RiskLevels.Medium);
        }

        var fastChange = successes.Any(s => successes
            .Where(o => o.At >= s.At && o.At <= s.At.AddHours(1))
            .Select(o => o.Ip).Distinct().Count() >= 3);
        if (fastChange)
        {
            findings.Add("Se usaron 3 o más IPs distintas en menos de una hora.");
            risk = Max(risk, RiskLevels.Medium);
        }

        if (events.Any(e => e.Action == "RefreshTokenReuse"))
        {
            findings.Add("Se detectó la reutilización de un token de sesión: podría haber sido robado.");
            risk = Max(risk, "alto");
        }

        if (risk == RiskLevels.Low && hasBaseline)
            findings.Add("No se detectó actividad sospechosa en tu cuenta.");

        var devices = BuildDevices(successes, recentFrom, hasBaseline, placeOf ?? countryOf);
        return new AccessResult(risk, hasBaseline, successes.Count, failed, newIps, newDevices, findings, newCountries, devices);
    }

    // Agrupa los ingresos por navegador + sistema + pais, como la lista de dispositivos de un servicio de streaming.
    private static List<AccessDevice> BuildDevices(
        List<AccessEvent> successes, DateTime recentFrom, bool hasBaseline, Func<string, string?>? countryOf) =>
        successes
            .GroupBy(e => (Name: DeviceName(e.UserAgent), Country: Place(e.Ip, countryOf)))
            .Select(g => new AccessDevice(
                g.Key.Name, g.Key.Country, g.Min(e => e.At), g.Max(e => e.At), g.Count(),
                hasBaseline && g.Min(e => e.At) >= recentFrom))
            .OrderByDescending(d => d.LastUse)
            .ToList();

    // Pais si se conoce; "Red local" si la IP es privada (tu propio equipo o red); null si no se pudo ubicar.
    private static string? Place(string ip, Func<string, string?>? countryOf) =>
        countryOf?.Invoke(ip) ?? (IsPrivate(ip) ? "Red local (tu equipo)" : null);

    public static bool IsPrivate(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return false;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (IPAddress.IsLoopback(a)) return true;
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168);
        }
        return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || (a.GetAddressBytes()[0] & 0xFE) == 0xFC;
    }

    public static string DeviceName(string agent)
    {
        if (string.IsNullOrWhiteSpace(agent)) return "Dispositivo desconocido";
        var a = agent;
        string browser =
            a.Contains("Edg/") ? "Edge" :
            a.Contains("OPR/") || a.Contains("Opera") ? "Opera" :
            a.Contains("Firefox/") ? "Firefox" :
            a.Contains("Chrome/") || a.Contains("CriOS/") ? "Chrome" :
            a.Contains("Safari/") ? "Safari" :
            a.StartsWith("curl", StringComparison.OrdinalIgnoreCase) ? "curl" :
            a.Contains("PostmanRuntime", StringComparison.OrdinalIgnoreCase) ? "Postman" :
            "Navegador";
        string os =
            a.Contains("Windows") ? "Windows" :
            a.Contains("Android") ? "Android" :
            a.Contains("iPhone") ? "iPhone" :
            a.Contains("iPad") ? "iPad" :
            a.Contains("Mac OS X") || a.Contains("Macintosh") ? "Mac" :
            a.Contains("Linux") ? "Linux" :
            "";
        return os.Length == 0 ? browser : $"{browser} en {os}";
    }

    // IP con el ultimo numero oculto y, si se conoce, el pais entre parentesis.
    private static string Describe(string ip, Func<string, string?>? countryOf)
    {
        var country = countryOf?.Invoke(ip);
        return country is null ? Mask(ip) : $"{Mask(ip)} ({country})";
    }

    private static int Rank(string risk) => risk == "alto" ? 2 : risk == RiskLevels.Medium ? 1 : 0;

    private static string Max(string a, string b) => Rank(a) >= Rank(b) ? a : b;

    private static string ShortAgent(string agent) =>
        agent.Length == 0 ? "(sin dato)" : agent.Length <= 60 ? agent : agent[..60] + "...";

    // Oculta el último número de la IP para no mostrarla completa.
    private static string Mask(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return "(desconocida)";
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
        var text = addr.ToString();
        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            var p = text.Split('.');
            return $"{p[0]}.{p[1]}.{p[2]}.x";
        }
        return string.Join(":", text.Split(':').Take(3)) + "::x";
    }
}
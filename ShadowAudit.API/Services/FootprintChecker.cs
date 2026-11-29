using System.Text.Json;
using System.Text.RegularExpressions;
using ShadowAudit.API.Models;

namespace ShadowAudit.API.Services;

public record FootprintSite(
    string Name, string UrlTemplate, string ProfileTemplate, string Category,
    int ExistsCode, string ExistsText, int MissingCode, string MissingText, string StripChars,
    bool AccountInHost = false);

public record FootprintResult(string Site, string Status, string? Url = null, string? Category = null, string? Reason = null);

public static class UsernameRules
{
    // Solo letras, numeros, punto, guion y guion bajo: el usuario no puede alterar la direccion consultada.
    public static bool IsValid(string? username) =>
        username is not null && Regex.IsMatch(username, @"^[A-Za-z0-9][A-Za-z0-9._-]{0,38}\z");
}

// Lista de sitios (proyecto WhatsMyName, CC BY-SA 4.0) incluida como recurso del proyecto.
public static class FootprintCatalog
{
    private static readonly Lazy<IReadOnlyList<FootprintSite>> _sites =
        new Lazy<IReadOnlyList<FootprintSite>>(Load);

    private static readonly HashSet<string> BlockedCategories =
        new(StringComparer.OrdinalIgnoreCase) { "xx NSFW xx", "archived" };

    public static IReadOnlyList<FootprintSite> Sites => _sites.Value;

    public static IReadOnlyList<string> Categories =>
        Sites.Select(s => s.Category).Where(c => c.Length > 0)
             .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(c => c).ToList();

    private static IReadOnlyList<FootprintSite> Load()
    {
        using var stream = typeof(FootprintCatalog).Assembly.GetManifestResourceStream("wmn-data.json")
            ?? throw new InvalidOperationException("Falta el recurso wmn-data.json.");
        using var doc = JsonDocument.Parse(stream);

        var list = new List<FootprintSite>();
        foreach (var s in doc.RootElement.GetProperty("sites").EnumerateArray())
        {
            // Solo sitios que se pueden revisar con un GET simple.
            if (Has(s, "post_body") || NeedsProtection(s) || NeedsHeaders(s)) continue;
            if (s.TryGetProperty("valid", out var valid) && valid.ValueKind == JsonValueKind.False) continue;

            var name = Str(s, "name");
            var uri = Str(s, "uri_check");
            var cat = Str(s, "cat");
            if (name.Length == 0 || BlockedCategories.Contains(cat)) continue;
            if (!uri.StartsWith("https://", StringComparison.Ordinal) || !uri.Contains("{account}")) continue;
            if (IsSearchPage(uri)) continue;
            if (!s.TryGetProperty("e_code", out var ec) || ec.ValueKind != JsonValueKind.Number) continue;
            if (!s.TryGetProperty("m_code", out var mc) || mc.ValueKind != JsonValueKind.Number) continue;

            var pretty = Str(s, "uri_pretty");
            if (!pretty.Contains("{account}")) pretty = uri;

            list.Add(new FootprintSite(name, uri, pretty, cat, ec.GetInt32(), Str(s, "e_string"),
                mc.GetInt32(), Str(s, "m_string"), Str(s, "strip_bad_char"), InHost(uri)));
        }
        return list;
    }

    // Paginas de busqueda: siempre responden bien y dan falsos positivos.
    private static bool IsSearchPage(string uri) =>
        uri.Contains("search", StringComparison.OrdinalIgnoreCase)
        || uri.Contains("query=", StringComparison.OrdinalIgnoreCase)
        || uri.Contains("?q=", StringComparison.OrdinalIgnoreCase)
        || uri.Contains("&q=", StringComparison.OrdinalIgnoreCase);

    // True si {account} va en el dominio (subdominio), por ejemplo https://{account}.sitio.com
    private static bool InHost(string uri)
    {
        var hostEnd = uri.IndexOf("/", 8, StringComparison.Ordinal);
        var at = uri.IndexOf("{account}", StringComparison.Ordinal);
        return hostEnd < 0 || at < hostEnd;
    }

    // Solo se acepta el sitio si el unico encabezado que pide es User-Agent (la API manda el suyo, honesto).
    private static bool NeedsHeaders(JsonElement s)
    {
        if (!s.TryGetProperty("headers", out var h) || h.ValueKind != JsonValueKind.Object) return false;
        return h.EnumerateObject().Any(p => !p.Name.Equals("User-Agent", StringComparison.OrdinalIgnoreCase));
    }

    // La proteccion "user-agent" no impide un GET simple: la API manda su propio User-Agent honesto.
    private static bool NeedsProtection(JsonElement s)
    {
        if (!s.TryGetProperty("protection", out var p) || p.ValueKind != JsonValueKind.Array) return Has(s, "protection");
        return p.EnumerateArray().Any(x => x.ValueKind != JsonValueKind.String
            || !string.Equals(x.GetString(), "user-agent", StringComparison.OrdinalIgnoreCase));
    }
    private static bool Has(JsonElement e, string p)
    {
        if (!e.TryGetProperty(p, out var v)) return false;
        return v.ValueKind switch
        {
            JsonValueKind.Null => false,
            JsonValueKind.String => v.GetString()!.Length > 0,
            JsonValueKind.Array => v.GetArrayLength() > 0,
            JsonValueKind.Object => v.EnumerateObject().Any(),
            _ => true
        };
    }

    private static string Str(JsonElement e, string p) =>
        e.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}

// Revisa si un nombre de usuario PROPIO existe en cientos de sitios publicos.
// Reutiliza SiteProbe: solo IPs publicas, solo puertos 80/443 y sin redirecciones automaticas.
public class FootprintChecker
{
    private const int MaxBodyBytes = 120_000;
    private const int MaxParallel = 40;
    private static readonly TimeSpan SiteTimeout = TimeSpan.FromSeconds(8);

    // Redes grandes que bloquean consultas automaticas: se devuelve el enlace para abrirlo a mano.
    private static readonly (string Name, string Template)[] ManualSites =
    {
        ("Instagram", "https://www.instagram.com/{u}/"),
        ("TikTok", "https://www.tiktok.com/@{u}"),
        ("X (Twitter)", "https://x.com/{u}"),
        ("Facebook", "https://www.facebook.com/{u}"),
        ("Threads", "https://www.threads.net/@{u}"),
        ("Snapchat", "https://www.snapchat.com/add/{u}"),
        ("YouTube", "https://www.youtube.com/@{u}"),
        ("Telegram", "https://t.me/{u}"),
        ("LinkedIn", "https://www.linkedin.com/in/{u}"),
        ("Twitch", "https://www.twitch.tv/{u}")
    };

    private readonly SiteProbe _probe;
    private readonly IReadOnlyList<FootprintSite>? _sites;

    public FootprintChecker(SiteProbe probe, IReadOnlyList<FootprintSite>? sites = null)
    {
        _probe = probe;
        _sites = sites;
    }

    public static IEnumerable<object> ManualLinks(string username) =>
        ManualSites.Select(s => (object)new
        {
            site = s.Name,
            url = s.Template.Replace("{u}", Uri.EscapeDataString(username))
        });

    public async Task<List<FootprintResult>> CheckAsync(
        string username, CancellationToken ct, IReadOnlyCollection<string>? categories = null)
    {
        var sites = (_sites ?? FootprintCatalog.Sites)
            .Where(s => categories is null || categories.Count == 0
                        || categories.Contains(s.Category, StringComparer.OrdinalIgnoreCase))
            .Where(s => !s.AccountInHost || HostSafe(username))
            .ToList();

        using var gate = new SemaphoreSlim(MaxParallel);
        var tasks = sites.Select(site => CheckSiteAsync(site, username, gate, ct));
        return (await Task.WhenAll(tasks)).ToList();
    }

    private async Task<FootprintResult> CheckSiteAsync(
        FootprintSite site, string username, SemaphoreSlim gate, CancellationToken ct)
    {
        var name = site.StripChars.Length == 0
            ? username
            : new string(username.Where(c => !site.StripChars.Contains(c)).ToArray());
        if (name.Length == 0) return new FootprintResult(site.Name, "indeterminado", null, site.Category);

        var encoded = Uri.EscapeDataString(name);
        var url = site.UrlTemplate.Replace("{account}", encoded);
        var profile = site.ProfileTemplate.Replace("{account}", encoded);

        await gate.WaitAsync(ct);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(SiteTimeout);
            var response = await FetchAsync(site, url, cts.Token);
            var status = Classify(site, response);
            var reason = status != "indeterminado" ? null : response is null ? "sin_respuesta" : $"http_{response.StatusCode}";
            if (status == "existe")
            {
                // Control: un usuario falso con la misma forma no debe aparecer como existente.
                var fake = Uri.EscapeDataString(FakeName(name));
                var control = await FetchAsync(site, site.UrlTemplate.Replace("{account}", fake), cts.Token);
                if (Classify(site, control) == "existe")
                {
                    status = "indeterminado";
                    reason = "control_falla";
                }
            }
            return new FootprintResult(site.Name, status, profile, site.Category, reason);
        }
        finally
        {
            gate.Release();
        }
    }

    // Nombre falso con la misma forma: si el usuario tiene punto, conserva lo de antes del punto.
    private static string FakeName(string name)
    {
        var random = Guid.NewGuid().ToString("N")[..12];
        var dot = name.IndexOf(".", StringComparison.Ordinal);
        return dot > 0 ? name[..dot] + "." + random : random;
    }

    // Los subdominios no admiten punto ni guion bajo en el usuario.
    private static bool HostSafe(string username) => !username.Contains(".") && !username.Contains("_");

    // Si la primera respuesta no es clara, sigue hasta 3 redirecciones. Cada salto pasa por SiteProbe.
    private async Task<ProbeResponse?> FetchAsync(FootprintSite site, string url, CancellationToken ct)
    {
        for (var hop = 0; ; hop++)
        {
            var response = await _probe.GetAsync(url, MaxBodyBytes, ct);
            if (response is null || Classify(site, response) != "indeterminado") return response;
            if (response.StatusCode < 300 || response.StatusCode > 399 || response.Location is null || hop >= 3)
                return response;

            if (!Uri.TryCreate(new Uri(url), response.Location, out var next) || next.Scheme != Uri.UriSchemeHttps)
                return response;
            url = next.AbsoluteUri;
        }
    }

    public static string Classify(FootprintSite site, ProbeResponse? r)
    {
        if (r is null) return "indeterminado";

        var exists = r.StatusCode == site.ExistsCode
                     && (site.ExistsText.Length == 0 || r.BodyText.Contains(site.ExistsText, StringComparison.Ordinal));
        var missing = r.StatusCode == site.MissingCode
                      && (site.MissingText.Length == 0 || r.BodyText.Contains(site.MissingText, StringComparison.Ordinal));

        if (missing && site.MissingText.Length > 0) return "no_existe";
        if (exists) return "existe";
        if (missing) return "no_existe";
        // 404 o 410 donde el sitio espera 200: la pagina del perfil no existe.
        return (r.StatusCode is 404 or 410) && site.ExistsCode != r.StatusCode ? "no_existe" : "indeterminado";
    }

    // Con cientos de sitios es normal aparecer en varios: sube a medio desde 10 coincidencias.
    public static string Risk(IEnumerable<FootprintResult> results) =>
        results.Count(r => r.Status == "existe") >= 10 ? RiskLevels.Medium : RiskLevels.Low;
}
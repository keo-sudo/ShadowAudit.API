using System.Net;
using System.Text.Json;

namespace ShadowAudit.API.Services;

public enum BreachStatus { Found, Clean, RateLimited, Unavailable }

public record BreachInfo(
    string Name,
    string? Year,
    string Description,
    IReadOnlyList<string> DataExposed,
    string PasswordRisk,
    long? Records,
    string? Reference);

public record BreachReport(BreachStatus Status, IReadOnlyList<BreachInfo> Breaches)
{
    public static BreachReport Of(BreachStatus status) => new(status, Array.Empty<BreachInfo>());
}

// Consulta XposedOrNot (gratuito, sin clave) para saber en qué filtraciones públicas aparece un correo.
// El correo viaja a ese servicio: la pantalla lo avisa. Aquí no se guarda ni se registra.
public class BreachService
{
    private const int MaxDescription = 400;

    private readonly HttpClient _http;
    private readonly ILogger<BreachService> _logger;

    public BreachService(HttpClient http, ILogger<BreachService> logger)
    {
        _http = http;
        _logger = logger;
    }

    public async Task<BreachReport> CheckAsync(string email, CancellationToken ct)
    {
        try
        {
            using var response = await _http.GetAsync($"breach-analytics?email={Uri.EscapeDataString(email)}", ct);

            // Sin filtraciones, el servicio responde "no encontrado"
            if (response.StatusCode == HttpStatusCode.NotFound) return BreachReport.Of(BreachStatus.Clean);
            if (response.StatusCode == HttpStatusCode.TooManyRequests) return BreachReport.Of(BreachStatus.RateLimited);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("XposedOrNot respondió {Status}", (int)response.StatusCode);
                return BreachReport.Of(BreachStatus.Unavailable);
            }

            return Parse(await response.Content.ReadAsStringAsync(ct));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _logger.LogWarning("No se pudo consultar XposedOrNot: {Tipo}", ex.GetType().Name);
            return BreachReport.Of(BreachStatus.Unavailable);
        }
    }

    public static BreachReport Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        if (root.ValueKind != JsonValueKind.Object) return BreachReport.Of(BreachStatus.Unavailable);

        if (!root.TryGetProperty("ExposedBreaches", out var exposed) ||
            exposed.ValueKind != JsonValueKind.Object ||
            !exposed.TryGetProperty("breaches_details", out var details) ||
            details.ValueKind != JsonValueKind.Array)
        {
            return BreachReport.Of(BreachStatus.Clean);
        }

        var list = new List<BreachInfo>();
        foreach (var item in details.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;

            var name = Text(item, "breach");
            if (string.IsNullOrWhiteSpace(name)) continue;

            var description = Text(item, "details") ?? string.Empty;
            if (description.Length > MaxDescription) description = description[..MaxDescription].TrimEnd() + "…";

            var data = (Text(item, "xposed_data") ?? string.Empty)
                .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(TranslateData)
                .ToList();

            long? records = item.TryGetProperty("xposed_records", out var r) && r.ValueKind == JsonValueKind.Number && r.TryGetInt64(out var n)
                ? n
                : null;

            var reference = Text(item, "references");
            if (reference is not null && !reference.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) reference = null;

            list.Add(new BreachInfo(
                name, Text(item, "xposed_date"), description, data,
                (Text(item, "password_risk") ?? "unknown").ToLowerInvariant(), records, reference));
        }

        return list.Count == 0
            ? BreachReport.Of(BreachStatus.Clean)
            : new BreachReport(BreachStatus.Found, list.OrderByDescending(b => b.Year, StringComparer.Ordinal).ToList());
    }

    // Riesgo del correo: depende de si se filtraron contraseñas y de qué tan fáciles de leer eran.
    public static string AssessRisk(IReadOnlyList<BreachInfo> breaches)
    {
        if (breaches.Count == 0) return "bajo";

        var withPassword = breaches.Where(b => b.DataExposed.Contains("contraseñas")).ToList();
        if (withPassword.Any(b => b.PasswordRisk is "plaintext" or "easytocrack")) return "alto";
        if (withPassword.Count > 0) return "medio";
        return "bajo";
    }

    public static string PasswordRiskText(string code) => code switch
    {
        "plaintext" => "se guardaron en texto plano: cualquiera pudo leerlas",
        "easytocrack" => "estaban protegidas de forma débil: son fáciles de descifrar",
        "stronghash" => "estaban bien protegidas",
        _ => "no se sabe cómo estaban guardadas"
    };

    private static string TranslateData(string value) => value switch
    {
        "Email addresses" => "correos",
        "Passwords" => "contraseñas",
        "Usernames" => "usuarios",
        "Names" => "nombres",
        "IP addresses" => "direcciones IP",
        "Phone numbers" => "teléfonos",
        "Geographic locations" => "ubicaciones",
        "Dates of birth" => "fechas de nacimiento",
        "Physical addresses" => "direcciones físicas",
        "Genders" => "géneros",
        _ => value
    };

    private static string? Text(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}

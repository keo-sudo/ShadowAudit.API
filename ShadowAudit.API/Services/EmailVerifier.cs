using System.Text.Json;

namespace ShadowAudit.API.Services;

// Dice si el buzón de un correo existe realmente.
// true = existe; false = no existe; null = no se pudo saber (sin clave, sin cuota, servicio caído
// o el servidor de correo no lo revela). Con null la búsqueda sigue como siempre.
public interface IEmailVerifier
{
    Task<bool?> MailboxExistsAsync(string email, CancellationToken ct);
}

// Usa Abstract API (plan gratuito: 100 verificaciones al mes). La clave viene de "Abstract:ApiKey".
// Para no gastar toda la cuota gratuita, la API deja de preguntar al llegar a MonthlyCap en el mes.
public class AbstractEmailVerifier : IEmailVerifier
{
    public const int MonthlyCap = 90;

    private static readonly object Gate = new();
    private static int _month;
    private static int _used;

    private readonly HttpClient _http;
    private readonly IConfiguration _config;
    private readonly ILogger<AbstractEmailVerifier> _logger;

    public AbstractEmailVerifier(HttpClient http, IConfiguration config, ILogger<AbstractEmailVerifier> logger)
    {
        _http = http;
        _config = config;
        _logger = logger;
    }

    public async Task<bool?> MailboxExistsAsync(string email, CancellationToken ct)
    {
        var apiKey = _config["Abstract:ApiKey"];
        if (string.IsNullOrWhiteSpace(apiKey)) return null;
        if (!Reserve(DateTime.UtcNow, MonthlyCap)) return null;

        try
        {
            using var response = await _http.GetAsync(
                $"?api_key={Uri.EscapeDataString(apiKey.Trim())}&email={Uri.EscapeDataString(email)}", ct);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("Abstract API respondió {Status} al verificar un correo", (int)response.StatusCode);
                return null;
            }

            return Parse(await response.Content.ReadAsStringAsync(ct));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _logger.LogWarning("No se pudo verificar el correo con Abstract API: {Tipo}", ex.GetType().Name);
            return null;
        }
    }

    // Acepta los dos formatos de respuesta de Abstract: "deliverability": "DELIVERABLE"
    // y "email_deliverability": { "status": "deliverable" }.
    public static bool? Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;

            string? status = null;
            if (root.TryGetProperty("deliverability", out var d) && d.ValueKind == JsonValueKind.String)
                status = d.GetString();
            else if (root.TryGetProperty("email_deliverability", out var ed) && ed.ValueKind == JsonValueKind.Object
                     && ed.TryGetProperty("status", out var s) && s.ValueKind == JsonValueKind.String)
                status = s.GetString();

            return status?.ToUpperInvariant() switch
            {
                "DELIVERABLE" => true,
                "UNDELIVERABLE" => false,
                _ => null
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // Cuenta las consultas del mes (en memoria: se reinicia con la app, así que es un tope aproximado).
    public static bool Reserve(DateTime utcNow, int cap)
    {
        var month = utcNow.Year * 12 + utcNow.Month;
        lock (Gate)
        {
            if (month != _month) { _month = month; _used = 0; }
            if (_used >= cap) return false;
            _used++;
            return true;
        }
    }

    public static void ResetQuota()
    {
        lock (Gate) { _month = 0; _used = 0; }
    }
}

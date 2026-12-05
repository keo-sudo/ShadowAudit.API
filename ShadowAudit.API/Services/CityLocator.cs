using System.Collections.Concurrent;
using System.Text.Json;

namespace ShadowAudit.API.Services;

// Ciudad y pais de una IP publica, en espanol (ej. "Lima, Perú"). Usa ipwho.is (gratis, sin clave).
public interface ICityLocator
{
    Task<string?> LocateAsync(string ip, CancellationToken ct);
}

public sealed class IpWhoCityLocator : ICityLocator
{
    private static readonly ConcurrentDictionary<string, (string? Place, DateTime Until)> Cache = new();
    private readonly HttpClient _http;

    public IpWhoCityLocator(HttpClient http) => _http = http;

    public async Task<string?> LocateAsync(string ip, CancellationToken ct)
    {
        if (!System.Net.IPAddress.TryParse(ip, out _)) return null;
        if (Cache.TryGetValue(ip, out var hit) && hit.Until > DateTime.UtcNow) return hit.Place;

        string? place = null;
        try
        {
            var json = await _http.GetStringAsync(
                $"https://ipwho.is/{Uri.EscapeDataString(ip)}?lang=es&fields=success,city,country", ct);
            place = Parse(json);
        }
        catch (Exception)
        {
            // Sin internet o servicio caido: se usa solo el pais de la tabla incluida.
        }

        if (Cache.Count > 500) Cache.Clear();
        Cache[ip] = (place, DateTime.UtcNow + (place is null ? TimeSpan.FromMinutes(10) : TimeSpan.FromHours(6)));
        return place;
    }

    public static string? Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.False) return null;
            var city = root.TryGetProperty("city", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() : null;
            var country = root.TryGetProperty("country", out var k) && k.ValueKind == JsonValueKind.String ? k.GetString() : null;
            if (string.IsNullOrWhiteSpace(country)) return null;
            return string.IsNullOrWhiteSpace(city) ? country : $"{city}, {country}";
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

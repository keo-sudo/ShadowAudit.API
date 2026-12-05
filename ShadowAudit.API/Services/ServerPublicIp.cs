namespace ShadowAudit.API.Services;

// IP publica de este servidor. Sirve para ubicar los ingresos hechos desde la propia red
// (por ejemplo, ShadowAudit corriendo en tu PC con Docker): ahi la IP que ve la API es privada.
public interface IServerPublicIp
{
    Task<string?> GetAsync(CancellationToken ct);
}

public sealed class HttpServerPublicIp : IServerPublicIp
{
    private static readonly TimeSpan Ttl = TimeSpan.FromHours(1);
    private static readonly TimeSpan FailTtl = TimeSpan.FromMinutes(10);
    private static string? _ip;
    private static DateTime _until = DateTime.MinValue;

    private readonly HttpClient _http;

    public HttpServerPublicIp(HttpClient http) => _http = http;

    public async Task<string?> GetAsync(CancellationToken ct)
    {
        if (DateTime.UtcNow < _until) return _ip;
        string? ip = null;
        try
        {
            var text = (await _http.GetStringAsync("https://api.ipify.org", ct)).Trim();
            if (System.Net.IPAddress.TryParse(text, out _)) ip = text;
        }
        catch (Exception)
        {
            // Sin internet o servicio caido: se queda sin ubicacion y se reintenta mas tarde.
        }
        _ip = ip;
        _until = DateTime.UtcNow + (ip is null ? FailTtl : Ttl);
        return ip;
    }
}

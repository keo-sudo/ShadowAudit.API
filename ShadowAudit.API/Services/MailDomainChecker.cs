using System.Globalization;
using DnsClient;

namespace ShadowAudit.API.Services;

// Dice si el dominio de un correo (lo que va después de la @) puede recibir correo.
// true = tiene servidor de correo; false = el dominio no existe o no recibe correo;
// null = no se pudo saber (DNS caído o lento): en ese caso la consulta sigue normal.
public interface IMailDomainChecker
{
    Task<bool?> CanReceiveMailAsync(string domain, CancellationToken ct);
}

public class DnsMailDomainChecker : IMailDomainChecker
{
    private readonly LookupClient _client = new(new LookupClientOptions
    {
        UseCache = true,
        Timeout = TimeSpan.FromSeconds(4),
        Retries = 1
    });

    public async Task<bool?> CanReceiveMailAsync(string domain, CancellationToken ct)
    {
        string ascii;
        try { ascii = new IdnMapping().GetAscii(domain.Trim().TrimEnd('.')); }
        catch (ArgumentException) { return false; }

        try
        {
            var mx = await _client.QueryAsync(ascii, QueryType.MX, cancellationToken: ct);
            if (mx.Answers.MxRecords().Any(r => r.Exchange.Value != ".")) return true;
            if (mx.Header.ResponseCode.ToString() == "NotExistentDomain") return false;
            if (mx.HasError) return null;

            // Sin MX, el correo puede ir al registro A/AAAA del propio dominio.
            var a = await _client.QueryAsync(ascii, QueryType.A, cancellationToken: ct);
            if (a.Answers.ARecords().Any()) return true;
            var aaaa = await _client.QueryAsync(ascii, QueryType.AAAA, cancellationToken: ct);
            return aaaa.Answers.AaaaRecords().Any();
        }
        catch (DnsResponseException) { return null; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
    }
}

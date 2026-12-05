using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace ShadowAudit.API.Services;

public record BodyAnalysis(
    int Points,
    List<EmailFinding> Findings,
    List<string> Reasons,
    List<string> Asks,
    int LinkCount,
    List<string> LinkHosts,
    bool Readable);

// Revisión local (sin IA ni servicios externos) del texto y los enlaces de un correo.
// Busca señales típicas de estafa; NO entiende todo lo que dice el mensaje y NO abre los enlaces.
public static class EmailBodyAnalyzer
{
    private static readonly HashSet<string> Shorteners = new(StringComparer.OrdinalIgnoreCase)
    {
        "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "goo.gl", "ow.ly", "rebrand.ly", "shorturl.at", "tiny.cc"
    };

    // Categoría -> frases (sin tildes, en minúsculas)
    private static readonly (string Key, string Ask, string[] Phrases)[] Signals =
    {
        ("urgencia", "te presiona para actuar rápido",
            new[] { "urgente", "inmediatamente", "de inmediato", "en 24 horas", "en 48 horas", "ultimo aviso", "ultima advertencia",
                    "sera suspendida", "sera bloqueada", "cuenta suspendida", "cuenta bloqueada", "act now", "immediately",
                    "account suspended", "will be suspended", "final notice" }),
        ("datos", "te pide confirmar tus datos o contraseña",
            new[] { "verifica tu cuenta", "verificar tu cuenta", "confirma tus datos", "confirmar tus datos", "actualiza tus datos",
                    "actualizar tus datos", "ingresa tu contrasena", "tu contrasena", "clave de acceso", "numero de tarjeta", "cvv",
                    "verify your account", "confirm your password", "update your payment", "confirm your identity" }),
        ("premio", "promete premios o dinero",
            new[] { "ganaste", "has ganado", "felicidades", "premio", "herencia", "gift card", "tarjeta de regalo", "you won", "lottery", "reclama tu" })
    };

    public static BodyAnalysis Analyze(string raw, string? fromDomain)
    {
        var findings = new List<EmailFinding>();
        var reasons = new List<string>();
        var asks = new List<string>();
        var points = 0;

        var text = ExtractBody(raw, out var readable);
        if (!readable || text.Length == 0)
            return new BodyAnalysis(0, findings, reasons, asks, 0, new List<string>(), false);

        // --- Frases de estafa ---
        var plain = Normalize(StripTags(text));
        var categories = 0;
        foreach (var (key, ask, phrases) in Signals)
        {
            var hit = phrases.FirstOrDefault(p => plain.Contains(p, StringComparison.Ordinal));
            if (hit is null) continue;

            categories++;
            asks.Add(ask);
            var severity = key == "datos" ? "media" : "baja";
            var pts = key == "datos" ? 2 : 1;
            findings.Add(new EmailFinding(severity, $"El texto {ask} (aparece \"{hit}\")."));
            points += pts;
        }

        if (categories >= 2)
        {
            points += 1;
            findings.Add(new EmailFinding("media", "El mensaje junta varias técnicas de estafa a la vez."));
        }

        // --- Enlaces ---
        var hosts = new List<string>();
        var mismatch = false;
        var ipLink = false;
        var punycode = false;
        var shortened = false;

        foreach (Match a in Regex.Matches(text, "<a\\s[^>]*href\\s*=\\s*[\"']?(https?://[^\"'\\s>]+)[\"']?[^>]*>(.*?)</a>",
                     RegexOptions.IgnoreCase | RegexOptions.Singleline, TimeSpan.FromSeconds(2)))
        {
            var host = HostOf(a.Groups[1].Value);
            var shown = Regex.Match(StripTags(a.Groups[2].Value), @"(?:https?://)?((?:[a-z0-9\-]+\.)+[a-z]{2,})", RegexOptions.IgnoreCase);
            if (host is not null && shown.Success && !Related(host, shown.Groups[1].Value.ToLowerInvariant())) mismatch = true;
        }

        foreach (Match m in Regex.Matches(text, @"https?://[^\s""'<>\)\]]+", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2)))
        {
            var host = HostOf(m.Value);
            if (host is null) continue;
            if (!hosts.Contains(host)) hosts.Add(host);
            if (hosts.Count >= 50) break;
        }

        foreach (var h in hosts)
        {
            if (IPAddress.TryParse(h, out _)) ipLink = true;
            else if (h.Contains("xn--")) punycode = true;
            else if (Shorteners.Contains(h)) shortened = true;
        }

        if (mismatch)
        {
            points += 3;
            reasons.Add("un enlace dice ir a un sitio pero lleva a otro");
            findings.Add(new EmailFinding("alta", "Hay un enlace cuyo texto muestra un sitio distinto al que realmente abre."));
        }
        if (ipLink)
        {
            points += 3;
            reasons.Add("un enlace va a una dirección numérica en vez de a una empresa");
            findings.Add(new EmailFinding("alta", "Hay un enlace que apunta a una dirección IP, algo que casi nunca usan empresas reales."));
        }
        if (punycode)
        {
            points += 3;
            reasons.Add("un enlace usa letras que imitan a otras");
            findings.Add(new EmailFinding("alta", "Hay un enlace con un dominio punycode (xn--), que puede imitar letras conocidas."));
        }
        if (shortened)
        {
            points += 2;
            reasons.Add("un enlace está acortado y no se ve a dónde lleva");
            findings.Add(new EmailFinding("media", "Hay enlaces acortados (bit.ly y similares): no se puede ver el destino real."));
        }

        var foreign = fromDomain is null
            ? new List<string>()
            : hosts.Where(h => !Related(h, fromDomain)).ToList();
        if (hosts.Count > 0 && fromDomain is not null && foreign.Count == hosts.Count)
        {
            points += 1;
            findings.Add(new EmailFinding("baja",
                "Ningún enlace apunta al dominio del remitente. Es normal en envíos masivos con seguimiento, pero conviene no abrirlos si no esperabas el correo."));
        }

        return new BodyAnalysis(points, findings, reasons, asks, hosts.Count, hosts.Take(5).ToList(), true);
    }

    // Texto del cuerpo: parte después de las cabeceras, con partes en base64 y quoted-printable decodificadas.
    private static string ExtractBody(string raw, out bool readable)
    {
        var all = raw.Replace("\r\n", "\n").Replace('\r', '\n');
        var split = all.IndexOf("\n\n", StringComparison.Ordinal);
        readable = true;
        if (split < 0) return string.Empty;

        var body = all[(split + 2)..];
        var sb = new StringBuilder();

        // Partes base64 (comunes en correos en HTML)
        foreach (Match m in Regex.Matches(body,
                     @"Content-Transfer-Encoding:\s*base64[^\n]*\n(?:[A-Za-z\-]+:[^\n]*\n)*\n([A-Za-z0-9+/=\n]{8,})",
                     RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2)))
        {
            try
            {
                var bytes = Convert.FromBase64String(m.Groups[1].Value.Replace("\n", ""));
                sb.Append(Encoding.UTF8.GetString(bytes)).Append('\n');
            }
            catch (FormatException) { }
        }

        var withoutBase64 = Regex.Replace(body, @"\n[A-Za-z0-9+/=]{60,}(?=\n)", "\n", RegexOptions.None, TimeSpan.FromSeconds(2));
        sb.Append(DecodeQuotedPrintable(withoutBase64));

        var text = sb.ToString();
        if (text.Length > 200_000) text = text[..200_000];

        // Si solo hay base64 que no se pudo leer, se avisa
        readable = text.Trim().Length > 0;
        return text;
    }

    private static string DecodeQuotedPrintable(string s)
    {
        s = s.Replace("=\n", "");
        return Regex.Replace(s, "=([0-9A-Fa-f]{2})", m =>
        {
            var b = Convert.ToByte(m.Groups[1].Value, 16);
            return b < 128 ? ((char)b).ToString() : m.Value;
        });
    }

    private static string StripTags(string s) =>
        WebUtility.HtmlDecode(Regex.Replace(s, "<[^>]*>", " ", RegexOptions.None, TimeSpan.FromSeconds(2)));

    private static string Normalize(string s)
    {
        var d = s.ToLowerInvariant().Normalize(NormalizationForm.FormD);
        var sb = new StringBuilder(d.Length);
        foreach (var c in d)
            if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark) sb.Append(c);
        return Regex.Replace(sb.ToString(), @"\s+", " ");
    }

    private static string? HostOf(string url)
    {
        if (!Uri.TryCreate(url.TrimEnd('.', ',', ';'), UriKind.Absolute, out var uri)) return null;
        return uri.Host.ToLowerInvariant();
    }

    private static bool Related(string a, string b) =>
        a == b || a.EndsWith("." + b) || b.EndsWith("." + a);
}

using System.IdentityModel.Tokens.Jwt;
using System.Net.Mail;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ShadowAudit.API.Data;
using ShadowAudit.API.Models;
using ShadowAudit.API.Services;

namespace ShadowAudit.API.Controllers;

[ApiController]
[AllowAnonymous]
[Route("api/breaches")]
public class BreachesController : ControllerBase
{
    private readonly BreachService _breaches;
    private readonly ShadowAuditDbContext _db;
    private readonly IMailDomainChecker _mail;
    private readonly IEmailVerifier _verifier;

    public BreachesController(BreachService breaches, ShadowAuditDbContext db, IMailDomainChecker mail, IEmailVerifier verifier)
    {
        _verifier = verifier;
        _breaches = breaches;
        _db = db;
        _mail = mail;
    }

    public record EmailBreachRequest(string? Email, string? Label);

    // Dice en qué filtraciones públicas aparece un correo (servicio externo XposedOrNot).
    // El correo NO se guarda ni se registra. Con "label" y sesión iniciada solo se guarda el riesgo.
    [HttpPost("email")]
    [SiteRateLimit("breach", 10, 60)]
    public async Task<IActionResult> CheckEmail([FromBody] EmailBreachRequest request, CancellationToken ct)
    {
        var email = (request.Email ?? string.Empty).Trim();
        if (!IsValidEmail(email))
            return BadRequest(new { message = "Escribe un correo válido, por ejemplo nombre@correo.com." });

        var userId = GetCurrentUserId();

        var labelError = FindingStore.ValidateLabel(request.Label, out var findingLabel, email);
        if (labelError is not null) return BadRequest(new { message = labelError });

        // Si el dominio no existe o no recibe correo, no tiene sentido buscarlo: se avisa y no se consulta a nadie.
        var domain = email[(email.LastIndexOf('@') + 1)..];
        if (await _mail.CanReceiveMailAsync(domain, ct) == false)
            return BadRequest(new { message = $"El dominio «{domain}» no existe o no recibe correo. Revisa cómo escribiste la dirección." });

        // Si hay clave de Abstract, se comprueba que el buzón exista. Si no existe, no hay nada que buscar.
        var exists = await _verifier.MailboxExistsAsync(email, ct);
        if (exists == false)
        {
            if (userId is not null) await WriteAudit(userId.Value);
            return Ok(new
            {
                risk = (string?)null,
                verdict = "Este correo no existe.",
                exists = false,
                count = 0,
                breaches = Array.Empty<object>(),
                note = "Revisa que lo hayas escrito bien.",
                finding = (object?)null
            });
        }

        var report = await _breaches.CheckAsync(email, ct);
        if (userId is not null) await WriteAudit(userId.Value);

        switch (report.Status)
        {
            case BreachStatus.Found:
            case BreachStatus.Clean:
                {
                    var found = report.Status == BreachStatus.Found;
                    var risk = BreachService.AssessRisk(report.Breaches);

                    FindingSaveResult? finding = null;
                    if (findingLabel is not null && userId is not null)
                    {
                        finding = await FindingStore.SaveAsync(
                            _db, userId.Value, FindingSource.Breach, RiskNormalizer.FromText(risk), findingLabel, ct);
                    }

                    return Ok(new
                    {
                        risk,
                        verdict = found
                            ? $"Tu correo aparece en {report.Breaches.Count} filtración(es) de datos."
                            : exists == true
                                ? "Limpio: no aparece en ninguna filtración conocida."
                                : "Este correo no aparece en ninguna filtración conocida.",
                        exists,
                        count = report.Breaches.Count,
                        breaches = report.Breaches.Select(b => new
                        {
                            name = b.Name,
                            year = b.Year,
                            description = b.Description,
                            dataExposed = b.DataExposed,
                            passwordRisk = b.PasswordRisk,
                            passwordRiskText = BreachService.PasswordRiskText(b.PasswordRisk),
                            records = b.Records,
                            reference = b.Reference
                        }),
                        note = found
                            ? "Ningún servicio conoce todas las filtraciones; puede haber más."
                            : exists == true
                                ? "Ningún servicio conoce todas las filtraciones, así que esto no es una garantía total."
                                : "No comprobamos que el buzón exista y ningún servicio conoce todas las filtraciones: esto no es una garantía total.",
                        finding
                    });
                }

            case BreachStatus.RateLimited:
                Response.Headers.RetryAfter = "60";
                return StatusCode(StatusCodes.Status429TooManyRequests, new
                {
                    message = "El servicio de filtraciones está recibiendo muchas consultas. Intenta en un minuto."
                });

            default:
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new
                {
                    message = "No se pudo consultar el servicio de filtraciones. Esto NO significa que tu correo esté limpio."
                });
        }
    }

    private static bool IsValidEmail(string value)
    {
        if (value.Length is < 5 or > 254 || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return false;

        try
        {
            var parsed = new MailAddress(value);
            return parsed.Address == value && parsed.Host.Contains('.');
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private Guid? GetCurrentUserId()
    {
        var value = User.FindFirstValue(ClaimTypes.NameIdentifier)
                    ?? User.FindFirstValue(JwtRegisteredClaimNames.Sub);
        return Guid.TryParse(value, out var id) ? id : null;
    }

    // Solo se registra que hubo una consulta. El correo consultado NO se guarda.
    private async Task WriteAudit(Guid userId)
    {
        var email = await _db.Users.AsNoTracking()
            .Where(u => u.Id == userId)
            .Select(u => u.Email)
            .FirstOrDefaultAsync() ?? string.Empty;

        var userAgent = Request.Headers.UserAgent.ToString();
        if (userAgent.Length > 256) userAgent = userAgent[..256];

        _db.AuditLogs.Add(new AuditLog
        {
            UserId = userId,
            Email = email.Length > 256 ? email[..256] : email,
            Action = "BreachCheckEmail",
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            UserAgent = userAgent,
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
    }
}

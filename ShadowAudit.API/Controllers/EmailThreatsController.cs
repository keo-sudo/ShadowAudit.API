using System.ComponentModel.DataAnnotations;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ShadowAudit.API.Data;
using ShadowAudit.API.Models;
using ShadowAudit.API.Services;

namespace ShadowAudit.API.Controllers;

public record EmailHeadersRequest(
    [Required(ErrorMessage = "Las cabeceras son obligatorias.")]
    [StringLength(65536, MinimumLength = 20, ErrorMessage = "Las cabeceras deben tener entre 20 y 65536 caracteres.")]
    string Headers,

    // Opcional: si lo mandas, el resultado se guarda como hallazgo para el reporte
    // (solo el riesgo y esta etiqueta; las cabeceras NO se guardan).
    [StringLength(100, ErrorMessage = "La etiqueta no puede pasar de 100 caracteres.")]
    string? Label = null);

[ApiController]
[AllowAnonymous]
[Route("api/threats")]
public class EmailThreatsController : ControllerBase
{
    private readonly ShadowAuditDbContext _db;

    public EmailThreatsController(ShadowAuditDbContext db)
    {
        _db = db;
    }

    [HttpPost("email-headers")]
    [RequestSizeLimit(131072)]
    public async Task<IActionResult> AnalyzeHeaders([FromBody] EmailHeadersRequest request, CancellationToken ct)
    {
        var userId = GetCurrentUserId();

        var labelError = FindingStore.ValidateLabel(request.Label, out var findingLabel);
        if (labelError is not null) return BadRequest(new { message = labelError });

        var analysis = EmailHeaderAnalyzer.Analyze(request.Headers);

        if (userId is not null) await WriteAudit(userId.Value);

        FindingSaveResult? finding = null;
        if (findingLabel is not null && userId is not null)
        {
            finding = await FindingStore.SaveAsync(
                _db, userId.Value, FindingSource.Email,
                RiskNormalizer.FromText(Convert.ToString(analysis.Risk)), findingLabel, ct);
        }

        return Ok(new
        {
            analysis.Risk,
            analysis.Score,
            analysis.Verdict,
            analysis.Summary,
            content = new
            {
                read = analysis.BodyRead,
                links = analysis.LinkCount,
                linkHosts = analysis.LinkHosts ?? new List<string>()
            },
            authentication = new
            {
                spf = analysis.Spf,
                dkim = analysis.Dkim,
                dmarc = analysis.Dmarc
            },
            sender = new
            {
                name = analysis.FromName,
                address = analysis.FromAddress,
                domain = analysis.FromDomain,
                replyToDomain = analysis.ReplyToDomain,
                returnPathDomain = analysis.ReturnPathDomain,
                dkimDomain = analysis.DkimDomain
            },
            route = new
            {
                hops = analysis.Hops,
                publicIps = analysis.PublicIps
            },
            analysis.Findings,
            note = "SPF, DKIM y DMARC solo son confiables si los anotó tu propio proveedor de correo (la cabecera de más arriba). El análisis busca señales de estafa en el texto y los enlaces, pero no abre los enlaces ni los adjuntos, y no entiende todo lo que dice el mensaje.",
            finding
        });
    }

    private Guid? GetCurrentUserId()
    {
        var value = User.FindFirstValue(ClaimTypes.NameIdentifier)
                    ?? User.FindFirstValue(JwtRegisteredClaimNames.Sub);
        return Guid.TryParse(value, out var id) ? id : null;
    }

    // Solo se registra que hubo una consulta. Las cabeceras NO se guardan.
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
            Action = "ThreatCheckEmail",
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            UserAgent = userAgent,
            CreatedAt = DateTime.UtcNow
        });
        await _db.SaveChangesAsync();
    }
}
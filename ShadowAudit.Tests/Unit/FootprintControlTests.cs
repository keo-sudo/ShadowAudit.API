using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowAudit.API.Services;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Unit;

public class FootprintControlTests
{
    private static readonly FootprintSite Sitio = new(
        "Sitio", "https://sitio.test/{account}", "https://sitio.test/{account}",
        "social", 200, "perfil", 404, "no encontrado", "", false);

    private static async Task<FootprintResult> Run(string username, Func<SentRequest, HttpResponseMessage> responder)
    {
        var handler = new FakeHttpHandler(responder);
        var probe = new SiteProbe(new HttpClient(handler), NullLogger<SiteProbe>.Instance);
        var results = await new FootprintChecker(probe, new[] { Sitio }).CheckAsync(username, CancellationToken.None);
        return results.Single();
    }

    private static HttpResponseMessage Page(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body) };

    private static HttpResponseMessage NotFound() =>
        new(HttpStatusCode.NotFound) { Content = new StringContent("no encontrado") };

    [Fact]
    public async Task Confirma_existe_si_el_usuario_falso_no_existe()
    {
        var r = await Run("keo", q => q.Uri.AbsolutePath == "/keo" ? Page("perfil") : NotFound());

        Assert.Equal("existe", r.Status);
    }

    [Fact]
    public async Task Descarta_el_sitio_que_dice_existe_a_cualquier_usuario()
    {
        var r = await Run("keo", _ => Page("perfil"));

        Assert.Equal("indeterminado", r.Status);
        Assert.Equal("control_falla", r.Reason);
    }

    [Fact]
    public async Task Descarta_el_sitio_que_ignora_lo_que_va_despues_del_punto()
    {
        var r = await Run("keo.bazz", q => q.Uri.AbsolutePath.StartsWith("/keo") ? Page("perfil") : NotFound());

        Assert.Equal("indeterminado", r.Status);
        Assert.Equal("control_falla", r.Reason);
    }

    [Fact]
    public async Task Acepta_el_usuario_con_punto_si_el_sitio_distingue_el_nombre_completo()
    {
        var r = await Run("keo.bazz", q => q.Uri.AbsolutePath == "/keo.bazz" ? Page("perfil") : NotFound());

        Assert.Equal("existe", r.Status);
    }
}
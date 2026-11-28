using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowAudit.API.Services;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Unit;

public class FootprintRedirectTests
{
    private static FootprintSite Sitio(bool inHost = false) => new(
        "Sitio", inHost ? "https://{account}.sitio.test/" : "https://sitio.test/{account}",
        "https://sitio.test/{account}", "social", 200, "perfil", 404, "no encontrado", "", inHost);

    private static (FootprintChecker Checker, FakeHttpHandler Handler) Build(
        Func<SentRequest, HttpResponseMessage> responder, FootprintSite site)
    {
        var handler = new FakeHttpHandler(responder);
        var probe = new SiteProbe(new HttpClient(handler), NullLogger<SiteProbe>.Instance);
        return (new FootprintChecker(probe, new[] { site }), handler);
    }

    private static HttpResponseMessage Redirect(string to) =>
        new(HttpStatusCode.MovedPermanently) { Headers = { Location = new Uri(to) } };

    private static HttpResponseMessage Page(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body) };

    [Fact]
    public async Task Sigue_una_redireccion_y_clasifica_la_respuesta_final()
    {
        var (checker, handler) = Build(
            r => r.Uri.AbsolutePath == "/keo" ? Redirect("https://sitio.test/perfil/keo")
                : r.Uri.AbsolutePath == "/perfil/keo" ? Page("perfil de keo")
                : new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("no encontrado") },
            Sitio());

        var results = await checker.CheckAsync("keo", CancellationToken.None);

        Assert.Equal("existe", results.Single().Status);
        Assert.Equal(3, handler.Sent.Count);
    }

    [Fact]
    public async Task No_sigue_mas_de_3_redirecciones()
    {
        var (checker, _) = Build(_ => Redirect("https://sitio.test/otra"), Sitio());

        var results = await checker.CheckAsync("keo", CancellationToken.None);

        Assert.Equal("indeterminado", results.Single().Status);
    }

    [Fact]
    public async Task Omite_los_sitios_con_subdominio_si_el_usuario_trae_punto()
    {
        var (checker, handler) = Build(_ => Page("perfil"), Sitio(inHost: true));

        var results = await checker.CheckAsync("a.b", CancellationToken.None);

        Assert.Empty(results);
        Assert.Empty(handler.Sent);
    }

    [Fact]
    public void El_catalogo_no_incluye_paginas_de_busqueda()
    {
        Assert.DoesNotContain(FootprintCatalog.Sites,
            s => s.UrlTemplate.Contains("search", StringComparison.OrdinalIgnoreCase));
    }
}
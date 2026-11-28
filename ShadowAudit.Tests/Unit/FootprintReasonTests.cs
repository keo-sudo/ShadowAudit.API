using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowAudit.API.Services;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Unit;

public class FootprintReasonTests
{
    [Fact]
    public async Task El_motivo_indica_el_codigo_cuando_es_indeterminado()
    {
        var site = new FootprintSite(
            "Sitio", "https://sitio.test/{account}", "https://sitio.test/{account}",
            "social", 200, "perfil", 404, "no encontrado", "", false);
        var handler = new FakeHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden));
        var probe = new SiteProbe(new HttpClient(handler), NullLogger<SiteProbe>.Instance);

        var results = await new FootprintChecker(probe, new[] { site }).CheckAsync("keo", CancellationToken.None);

        Assert.Equal("indeterminado", results.Single().Status);
        Assert.Equal("http_403", results.Single().Reason);
    }
}
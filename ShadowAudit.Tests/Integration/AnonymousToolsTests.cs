using System.Net;
using System.Net.Http.Json;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Integration;

// Las herramientas se pueden usar sin cuenta. Solo lo personal (informe, hallazgos, accesos, sitios) pide sesion.
[Collection("api")]
public class AnonymousToolsTests
{
    private readonly TestApiFactory _f;

    public AnonymousToolsTests(ApiFixture fixture)
    {
        _f = fixture.Factory;
    }

    [Fact]
    public async Task Email_headers_work_without_an_account()
    {
        var response = await _f.NewClient().PostAsJsonAsync("/api/threats/email-headers", new { headers = Samples.PhishingHeaders });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Without_an_account_a_label_is_ignored_and_nothing_is_saved()
    {
        var response = await _f.NewClient().PostAsJsonAsync("/api/threats/email-headers",
            new { headers = Samples.PhishingHeaders, label = "correo de prueba" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(System.Text.Json.JsonValueKind.Null, (await response.Json()).GetProperty("finding").ValueKind);
    }

    [Theory]
    [InlineData("/api/network/ports")]
    [InlineData("/api/iot/ports")]
    public async Task Pasted_text_tools_do_not_ask_for_login(string url)
    {
        var response = await _f.NewClient().PostAsJsonAsync(url, new { output = "TCP 0.0.0.0:3389 0.0.0.0:0 LISTENING" });

        Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("GET", "/api/report")]
    [InlineData("GET", "/api/findings")]
    [InlineData("POST", "/api/access/review")]
    [InlineData("GET", "/api/sites")]
    public async Task Personal_data_still_requires_login(string method, string url)
    {
        var response = await _f.NewClient().SendAsync(new HttpRequestMessage(new HttpMethod(method), url));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}

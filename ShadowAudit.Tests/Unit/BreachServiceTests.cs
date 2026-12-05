using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowAudit.API.Services;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Unit;

public class BreachServiceTests
{
    private static BreachService Create(FakeHttpHandler handler)
    {
        var http = new HttpClient(handler) { BaseAddress = new Uri("https://api.xposedornot.com/v1/") };
        return new BreachService(http, NullLogger<BreachService>.Instance);
    }

    [Fact]
    public async Task Breaches_are_parsed_translated_and_sorted_newest_first()
    {
        var report = await Create(FakeHttpHandler.Always(HttpStatusCode.OK, FakeBreaches.Real))
            .CheckAsync("a@b.com", CancellationToken.None);

        Assert.Equal(BreachStatus.Found, report.Status);
        Assert.Equal(new[] { "AlienStealerLogs", "Alleged-SOCRadar", "SoarGames", "Canva" }, report.Breaches.Select(b => b.Name).ToArray());
        Assert.Equal(new[] { "correos", "contraseñas" }, report.Breaches[0].DataExposed.ToArray());
        Assert.Equal("plaintext", report.Breaches[0].PasswordRisk);
        Assert.Equal(299646818, report.Breaches[0].Records);
    }

    [Fact]
    public async Task Only_https_references_are_kept()
    {
        var report = await Create(FakeHttpHandler.Always(HttpStatusCode.OK, FakeBreaches.Real))
            .CheckAsync("a@b.com", CancellationToken.None);

        Assert.Equal("https://socradar.io/response", report.Breaches.Single(b => b.Name == "Alleged-SOCRadar").Reference);
        Assert.Null(report.Breaches.Single(b => b.Name == "Canva").Reference);
    }

    [Fact]
    public async Task The_email_is_url_encoded_in_the_request()
    {
        var handler = FakeHttpHandler.Always(HttpStatusCode.OK, FakeBreaches.OneBreach);

        await Create(handler).CheckAsync("a+b@c.com", CancellationToken.None);

        Assert.Contains("email=a%2Bb%40c.com", handler.Sent.Single().Uri.Query);
    }

    [Fact]
    public async Task Not_found_means_clean()
    {
        var report = await Create(FakeHttpHandler.Always(HttpStatusCode.NotFound, "{\"Error\":\"Not found\"}"))
            .CheckAsync("a@b.com", CancellationToken.None);

        Assert.Equal(BreachStatus.Clean, report.Status);
    }

    [Fact]
    public async Task A_response_without_breaches_means_clean()
    {
        var report = await Create(FakeHttpHandler.Always(HttpStatusCode.OK, "{\"ExposedBreaches\":null}"))
            .CheckAsync("a@b.com", CancellationToken.None);

        Assert.Equal(BreachStatus.Clean, report.Status);
    }

    [Fact]
    public async Task Too_many_requests_is_reported()
    {
        var report = await Create(FakeHttpHandler.Always(HttpStatusCode.TooManyRequests))
            .CheckAsync("a@b.com", CancellationToken.None);

        Assert.Equal(BreachStatus.RateLimited, report.Status);
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.BadGateway)]
    public async Task Server_errors_are_unavailable_not_clean(HttpStatusCode status)
    {
        var report = await Create(FakeHttpHandler.Always(status)).CheckAsync("a@b.com", CancellationToken.None);

        Assert.Equal(BreachStatus.Unavailable, report.Status);
    }

    [Fact]
    public async Task Network_failures_and_garbage_are_unavailable()
    {
        var down = await Create(FakeHttpHandler.Throwing(new HttpRequestException("sin red")))
            .CheckAsync("a@b.com", CancellationToken.None);
        var garbage = await Create(FakeHttpHandler.Always(HttpStatusCode.OK, "no es json"))
            .CheckAsync("a@b.com", CancellationToken.None);

        Assert.Equal(BreachStatus.Unavailable, down.Status);
        Assert.Equal(BreachStatus.Unavailable, garbage.Status);
    }

    [Fact]
    public void Long_descriptions_are_cut()
    {
        var json = "{\"ExposedBreaches\":{\"breaches_details\":[{\"breach\":\"X\",\"details\":\"" + new string('a', 900) + "\",\"xposed_data\":\"Passwords\"}]}}";

        var report = BreachService.Parse(json);

        Assert.True(report.Breaches.Single().Description.Length <= 401);
    }

    [Fact]
    public void Risk_is_high_with_readable_passwords_medium_with_protected_ones_low_without()
    {
        BreachInfo B(string risk, params string[] data) => new("X", "2024", "", data, risk, null, null);

        Assert.Equal("alto", BreachService.AssessRisk(new[] { B("plaintext", "contraseñas") }));
        Assert.Equal("alto", BreachService.AssessRisk(new[] { B("easytocrack", "contraseñas") }));
        Assert.Equal("medio", BreachService.AssessRisk(new[] { B("stronghash", "contraseñas") }));
        Assert.Equal("bajo", BreachService.AssessRisk(new[] { B("unknown", "correos") }));
        Assert.Equal("bajo", BreachService.AssessRisk(Array.Empty<BreachInfo>()));
    }
}

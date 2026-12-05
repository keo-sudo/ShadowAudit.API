using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ShadowAudit.API.Services;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Unit;

public class EmailVerifierTests
{
    private static AbstractEmailVerifier Create(FakeHttpHandler handler, string? apiKey = "clave-de-prueba")
    {
        var values = new Dictionary<string, string?>();
        if (apiKey is not null) values["Abstract:ApiKey"] = apiKey;
        var config = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        var http = new HttpClient(handler) { BaseAddress = new Uri("https://emailreputation.abstractapi.com/v1/") };
        AbstractEmailVerifier.ResetQuota();
        return new AbstractEmailVerifier(http, config, NullLogger<AbstractEmailVerifier>.Instance);
    }

    [Theory]
    [InlineData("{\"deliverability\":\"DELIVERABLE\"}", true)]
    [InlineData("{\"deliverability\":\"UNDELIVERABLE\"}", false)]
    [InlineData("{\"deliverability\":\"UNKNOWN\"}", null)]
    [InlineData("{\"email_deliverability\":{\"status\":\"deliverable\"}}", true)]
    [InlineData("{\"email_deliverability\":{\"status\":\"undeliverable\"}}", false)]
    [InlineData("{\"otra\":1}", null)]
    [InlineData("no es json", null)]
    [InlineData("[]", null)]
    public void Parse_reads_both_response_formats(string json, bool? expected)
    {
        Assert.Equal(expected, AbstractEmailVerifier.Parse(json));
    }

    [Fact]
    public async Task Without_a_key_nothing_is_sent()
    {
        var handler = FakeHttpHandler.Always(HttpStatusCode.OK, "{\"deliverability\":\"DELIVERABLE\"}");

        var result = await Create(handler, apiKey: null).MailboxExistsAsync("a@b.com", CancellationToken.None);

        Assert.Null(result);
        Assert.Empty(handler.Sent);
    }

    [Fact]
    public async Task The_key_and_the_email_are_url_encoded()
    {
        var handler = FakeHttpHandler.Always(HttpStatusCode.OK, "{\"deliverability\":\"UNDELIVERABLE\"}");

        var result = await Create(handler).MailboxExistsAsync("a+b@ejemplo.com", CancellationToken.None);

        Assert.False(result);
        Assert.Contains("api_key=clave-de-prueba", handler.Sent[0].Uri.Query);
        Assert.Contains("email=a%2Bb%40ejemplo.com", handler.Sent[0].Uri.Query);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task Service_errors_mean_unknown(HttpStatusCode status)
    {
        var result = await Create(FakeHttpHandler.Always(status)).MailboxExistsAsync("a@b.com", CancellationToken.None);

        Assert.Null(result);
    }

    [Fact]
    public async Task Network_failures_mean_unknown()
    {
        var result = await Create(FakeHttpHandler.Throwing(new HttpRequestException("sin red")))
            .MailboxExistsAsync("a@b.com", CancellationToken.None);

        Assert.Null(result);
    }

    [Fact]
    public void The_monthly_cap_stops_new_checks_and_resets_next_month()
    {
        AbstractEmailVerifier.ResetQuota();
        var day = new DateTime(2026, 12, 4, 12, 0, 0, DateTimeKind.Utc);

        Assert.True(AbstractEmailVerifier.Reserve(day, 2));
        Assert.True(AbstractEmailVerifier.Reserve(day, 2));
        Assert.False(AbstractEmailVerifier.Reserve(day, 2));
        Assert.True(AbstractEmailVerifier.Reserve(day.AddMonths(1), 2));

        AbstractEmailVerifier.ResetQuota();
    }
}

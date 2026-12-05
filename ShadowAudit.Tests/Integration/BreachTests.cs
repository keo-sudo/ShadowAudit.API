using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Integration;

// "¿Mi correo se filtró?": funciona sin cuenta y nunca devuelve ni guarda el correo.
[Collection("api")]
public class BreachTests
{
    private readonly TestApiFactory _f;

    public BreachTests(ApiFixture fixture)
    {
        _f = fixture.Factory;
    }

    [Fact]
    public async Task It_works_without_an_account_and_lists_the_breaches()
    {
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.OK, FakeBreaches.OneBreach);

        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "persona@ejemplo.com" });
        var json = await response.Json();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("alto", json.GetProperty("risk").GetString());
        Assert.Equal(1, json.GetProperty("count").GetInt32());
        Assert.Equal("AlienStealerLogs", json.GetProperty("breaches")[0].GetProperty("name").GetString());
    }

    [Fact]
    public async Task The_response_never_echoes_the_email()
    {
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.OK, FakeBreaches.OneBreach);

        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "secreto.unico@ejemplo.com" });

        Assert.DoesNotContain("secreto.unico", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_clean_email_is_low_risk_with_a_warning_note()
    {
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.NotFound, "{\"Error\":\"Not found\"}");

        var json = await (await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "limpio@ejemplo.com" })).Json();

        Assert.Equal("bajo", json.GetProperty("risk").GetString());
        Assert.Equal(0, json.GetProperty("count").GetInt32());
        Assert.Contains("no es una garantía", json.GetProperty("note").GetString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("sin-arroba")]
    [InlineData("dos@@ejemplo.com")]
    [InlineData("con espacio@ejemplo.com")]
    [InlineData("a@sinpunto")]
    public async Task Invalid_emails_are_rejected_before_calling_the_service(string email)
    {
        var before = _f.BreachHandler.Sent.Count;

        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(before, _f.BreachHandler.Sent.Count);
    }

    [Fact]
    public async Task A_label_that_contains_the_email_is_rejected()
    {
        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email",
            new { email = "persona@ejemplo.com", label = "persona@ejemplo.com" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Without_an_account_a_label_saves_nothing()
    {
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.OK, FakeBreaches.OneBreach);

        var json = await (await _f.NewClient().PostAsJsonAsync("/api/breaches/email",
            new { email = "persona@ejemplo.com", label = "mi correo" })).Json();

        Assert.Equal(JsonValueKind.Null, json.GetProperty("finding").ValueKind);
    }

    [Fact]
    public async Task When_the_service_is_down_the_answer_is_503_not_clean()
    {
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.InternalServerError);

        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "persona@ejemplo.com" });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    [Fact]
    public async Task Each_ip_has_a_hourly_limit()
    {
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.OK, FakeBreaches.OneBreach);
        var client = _f.NewClient();

        for (var i = 0; i < 10; i++)
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsJsonAsync("/api/breaches/email", new { email = "persona@ejemplo.com" })).StatusCode);

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.PostAsJsonAsync("/api/breaches/email", new { email = "persona@ejemplo.com" })).StatusCode);
    }

    [Fact]
    public async Task A_domain_that_does_not_exist_is_rejected_without_calling_the_service()
    {
        _f.Mail.Missing.Add("dominio-inventado.zzz");
        var before = _f.BreachHandler.Sent.Count;

        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "hola@dominio-inventado.zzz" });
        var json = await response.Json();

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("no existe", json.GetProperty("message").GetString());
        Assert.Equal(before, _f.BreachHandler.Sent.Count);
    }

    [Fact]
    public async Task If_the_dns_check_cannot_tell_the_search_goes_ahead()
    {
        _f.Mail.Unknown = true;
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.NotFound, "{}");

        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "persona@ejemplo.com" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        _f.Mail.Unknown = false;
    }

    [Fact]
    public async Task A_mailbox_that_does_not_exist_says_so_and_skips_the_breach_search()
    {
        _f.Verifier.Result = false;
        var before = _f.BreachHandler.Sent.Count;
        try
        {
            var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "no-existe@ejemplo.com" });
            var json = await response.Json();

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.False(json.GetProperty("exists").GetBoolean());
            Assert.Contains("no existe", json.GetProperty("verdict").GetString());
            Assert.Equal(0, json.GetProperty("count").GetInt32());
            Assert.Equal(before, _f.BreachHandler.Sent.Count);
        }
        finally { _f.Verifier.Result = null; }
    }

    [Fact]
    public async Task An_existing_clean_mailbox_is_reported_as_clean()
    {
        _f.Verifier.Result = true;
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.NotFound, "{}");
        try
        {
            var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "real@ejemplo.com" });
            var json = await response.Json();

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.True(json.GetProperty("exists").GetBoolean());
            Assert.StartsWith("Limpio", json.GetProperty("verdict").GetString());
            Assert.Equal("bajo", json.GetProperty("risk").GetString());
        }
        finally { _f.Verifier.Result = null; }
    }

    [Fact]
    public async Task When_the_mailbox_cannot_be_checked_the_old_message_is_used()
    {
        _f.Verifier.Result = null;
        _f.BreachResponder = _ => FakeHttpHandler.Response(HttpStatusCode.NotFound, "{}");

        var response = await _f.NewClient().PostAsJsonAsync("/api/breaches/email", new { email = "desconocido@ejemplo.com" });
        var json = await response.Json();

        Assert.Equal(JsonValueKind.Null, json.GetProperty("exists").ValueKind);
        Assert.Contains("No comprobamos que el buzón exista", json.GetProperty("note").GetString());
    }
}

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using ShadowAudit.Tests.Support;

namespace ShadowAudit.Tests.Integration;

[Collection("api")]
public class HomePageTests
{
    private readonly TestApiFactory _f;

    public HomePageTests(ApiFixture fixture)
    {
        _f = fixture.Factory;
    }

    [Fact]
    public async Task Home_page_is_served_and_only_allows_its_own_scripts()
    {
        var response = await _f.NewClient().GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("ShadowAudit", await response.Content.ReadAsStringAsync());

        var csp = response.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("script-src 'self'", csp);
        Assert.Contains("font-src 'self'", csp);
        Assert.DoesNotContain("unsafe-inline", csp);
        Assert.DoesNotContain("unsafe-eval", csp);
    }

    [Theory]
    [InlineData("/app.js")]
    [InlineData("/ascii.js")]
    [InlineData("/style.css")]
    [InlineData("/img/ojo.png")]
    [InlineData("/img/logo.svg")]
    [InlineData("/fonts/share-tech-mono-latin-400-normal.woff2")]
    [InlineData("/empezar")]
    [InlineData("/cuenta")]
    [InlineData("/informe")]
    [InlineData("/accesos")]
    [InlineData("/contrasena")]
    [InlineData("/huella")]
    [InlineData("/correo")]
    [InlineData("/foto")]
    [InlineData("/red")]
    [InlineData("/camaras")]
    [InlineData("/ip")]
    [InlineData("/enlace")]
    public async Task Page_files_are_served(string path)
    {
        var response = await _f.NewClient().GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("/correo.html", "/correo")]
    [InlineData("/index.html", "/")]
    [InlineData("/red.html?x=1", "/red?x=1")]
    public async Task Old_html_addresses_redirect_to_the_clean_one(string old, string clean)
    {
        var response = await _f.NewClient().GetAsync(old);

        Assert.Equal(HttpStatusCode.MovedPermanently, response.StatusCode);
        Assert.Equal(clean, response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task A_clean_address_with_no_file_behind_it_is_not_found()
    {
        var response = await _f.NewClient().GetAsync("/no-existe");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Page_files_are_always_revalidated_so_an_old_style_is_never_mixed_with_a_new_page()
    {
        var response = await _f.NewClient().GetAsync("/style.css");

        Assert.True(response.Headers.CacheControl?.NoCache);
    }

    [Fact]
    public async Task The_API_keeps_the_strict_policy_that_allows_nothing()
    {
        var response = await _f.NewClient().GetAsync("/api/config");

        Assert.Contains("default-src 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.DoesNotContain("script-src", response.Headers.GetValues("Content-Security-Policy").Single());
    }

    [Fact]
    public async Task Registration_is_open_by_default()
    {
        var json = await _f.NewClient().GetFromJsonAsync<JsonElement>("/api/config");

        Assert.True(json.GetProperty("registrationOpen").GetBoolean());
    }

    [Fact]
    public async Task Closed_registration_rejects_new_accounts_but_existing_ones_can_still_log_in()
    {
        var user = TestUser.New();
        Assert.Equal(HttpStatusCode.OK, (await _f.NewClient().Register(user)).StatusCode);

        using var closed = _f.WithWebHostBuilder(b => b.UseSetting("Registration:Open", "false"));
        var client = closed.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false
        });

        var config = await client.GetFromJsonAsync<JsonElement>("/api/config");
        Assert.False(config.GetProperty("registrationOpen").GetBoolean());

        Assert.Equal(HttpStatusCode.Forbidden, (await client.Register(TestUser.New())).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.Login(user)).StatusCode);
    }
}
